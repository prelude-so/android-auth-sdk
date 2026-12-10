package so.prelude.android.auth

import kotlinx.coroutines.sync.withLock
import so.prelude.android.auth.http.ListSessionsResponse
import so.prelude.android.auth.http.SessionViewResponse
import java.time.Instant
import java.time.format.DateTimeParseException

/*
 * List + revoke surfaces for [PreludeAuthClient].
 *
 * Both routes are protected, so the request runs through
 * `[autoRefreshInterceptor, dpopInterceptor]` (auto-refresh outermost;
 * DPoP innermost so the proof signs the refreshed bearer).
 *
 * A target that includes the calling session ([PreludeRevokeTarget.All],
 * [PreludeRevokeTarget.Mine], or [PreludeRevokeTarget.Session] whose
 * id matches the cached `sid`) wipes the per-domain stores and bumps
 * the session epoch after the server round-trip. Unlike `logout`, the
 * wipe is not first: revoke is an explicit user action and a transport
 * failure should leave the caller able to retry.
 *
 * Concurrent callers serialise on [PreludeAuthClient.revokeMutex]
 * rather than coalesce, since targets vary. The second of two
 * same-target callers may see `Unauthorized` once the first has
 * revoked the calling session.
 */

// MARK: - List

/**
 * Fetch a page of active sessions for the authenticated user.
 *
 * `GET /v1/session/me/list?limit=&offset=` — both query params are
 * omitted when [PreludeListSessionsOptions.limit] /
 * [PreludeListSessionsOptions.offset] are `null`, so the server picks
 * its own defaults.
 *
 * Throws the standard transport hierarchy
 * ([PreludeAuthError.Network], [PreludeAuthError.Timeout]),
 * [PreludeAuthError.Unauthorized] when the session is expired and
 * the auto-refresh interceptor cannot recover it, and
 * [PreludeAuthError.Generic] (`code = "decoding_failed"`) when a
 * timestamp in the response can't be parsed as ISO 8601.
 */
suspend fun PreludeAuthClient.listSessions(
    options: PreludeListSessionsOptions = PreludeListSessionsOptions(),
): PreludeListSessionsResponse {
    val url =
        sessionUrl("me/list")
            .apply {
                options.limit?.let { addQueryParameter("limit", it.toString()) }
                options.offset?.let { addQueryParameter("offset", it.toString()) }
            }.build()

    val request = buildSessionRequest(url, method = "GET").build()

    val (body, _) =
        httpClient.sendJson(
            request = request,
            deserializer = ListSessionsResponse.serializer(),
            interceptors = listOf(autoRefreshInterceptor, dpopInterceptor),
        )

    return PreludeListSessionsResponse(
        sessions = body.sessions.map { it.toPublic() },
        total = body.total,
        limit = body.limit,
        offset = body.offset,
    )
}

// MARK: - Revoke

/**
 * Revoke one or more sessions for the authenticated user.
 *
 * `POST /v1/session/me/revoke?target=&session_id=` — the
 * `session_id` query param is attached only for
 * [PreludeRevokeTarget.Session]; the type system enforces that the
 * id is provided when (and only when) the target needs one.
 *
 * On success and when [target] kills the calling session
 * ([PreludeRevokeTarget.All], [PreludeRevokeTarget.Mine], or a
 * [PreludeRevokeTarget.Session] whose id matches the cached `sid`)
 * the SDK drains any in-flight refresh, clears the per-domain stores
 * (DPoP key + nonce, refresh token, access-token cache) and bumps
 * [PreludeAuthClient.sessionEpoch], so a racing refresh surfaces as
 * [PreludeAuthError.Unauthorized] instead of resurrecting the
 * session. Order is **drain → wipe → bump**, as in `logout`.
 *
 * Throws the standard transport / auth hierarchy
 * ([PreludeAuthError.Network], [PreludeAuthError.Timeout],
 * [PreludeAuthError.Unauthorized], [PreludeAuthError.RateLimited],
 * [PreludeAuthError.Forbidden]) and
 * [PreludeAuthError.Generic] for any other unmapped server code
 * (e.g. `not_found` for an unknown session id — the SDK does not
 * enumerate this separately today).
 */
suspend fun PreludeAuthClient.revokeSessions(target: PreludeRevokeTarget) =
    revokeMutex.withLock {
        // Capture `sid` BEFORE the round-trip: a concurrent [invalidateCache]
        // or auto-refresh could rotate the cached `sid` mid-call and make the
        // wipe-and-bump decision skip a wipe it should have run.
        val priorSessionId = getSessionId()

        val url =
            sessionUrl("me/revoke")
                .addQueryParameter("target", target.wireValue)
                .apply {
                    if (target is PreludeRevokeTarget.Session) {
                        addQueryParameter("session_id", target.sessionId)
                    }
                }.build()

        val request = buildSessionRequest(url).build()

        httpClient.sendExpectingNoBody(
            request = request,
            interceptors = listOf(autoRefreshInterceptor, dpopInterceptor),
        )

        if (revocationTouchesCurrentSession(target, priorSessionId)) {
            // Same drain rationale as `logout`.
            inflightRefresh.joinIfRunning()
            // Captured so the bump below ALWAYS runs.
            val wipeError: Throwable? =
                try {
                    clearAllStores()
                    null
                } catch (e: Throwable) {
                    e
                }
            // Bump AFTER the wipe, as in `logout`.
            sessionEpoch.getAndIncrement()
            wipeError?.let { throw it }
        }
    }

// MARK: - Internals

/**
 * Whether [target] revokes the calling session — drives the
 * post-revoke wipe-and-bump above.
 *
 * `Session` matches [target]'s id against [priorSessionId], the `sid`
 * snapshot captured BEFORE the round-trip, so revoking a sibling
 * device leaves THIS client untouched. A null `priorSessionId` (e.g.
 * token cache cleared between calls) reads as "not us" and skips the
 * wipe — safer than wiping on a maybe-match.
 */
private fun revocationTouchesCurrentSession(
    target: PreludeRevokeTarget,
    priorSessionId: String?,
): Boolean =
    when (target) {
        PreludeRevokeTarget.All, PreludeRevokeTarget.Mine -> true
        PreludeRevokeTarget.Others -> false
        is PreludeRevokeTarget.Session -> priorSessionId != null && priorSessionId == target.sessionId
    }

/**
 * Map a wire entry to its public type.
 *
 * A bad timestamp fails the whole page rather than skipping the entry:
 * it more likely means server contract drift, which a partial page
 * would mask.
 */
private fun SessionViewResponse.toPublic(): PreludeSessionView =
    PreludeSessionView(
        id = id,
        deviceModel = deviceModel,
        deviceType = PreludeSessionDeviceType.fromWire(deviceType),
        osVersion = osVersion,
        countryCode = countryCode,
        createdAt = parseInstant(createdAt, "created_at"),
        lastSeenAt = parseInstant(lastSeenAt, "last_seen_at"),
        expiresAt = parseInstant(expiresAt, "expires_at"),
    )

/**
 * ISO 8601 → [Instant], surfacing parse failures as the SDK's
 * structured decode error rather than a JDK [DateTimeParseException].
 */
private fun parseInstant(
    value: String,
    field: String,
): Instant =
    try {
        Instant.parse(value)
    } catch (e: DateTimeParseException) {
        throw PreludeAuthError.Generic(
            code = "decoding_failed",
            displayMessage = "Failed to parse `$field` as ISO 8601: $value",
        )
    }
