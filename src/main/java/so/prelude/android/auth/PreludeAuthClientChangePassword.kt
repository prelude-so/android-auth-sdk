package so.prelude.android.auth

import kotlinx.coroutines.CancellationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import okhttp3.RequestBody.Companion.toRequestBody
import so.prelude.android.auth.crypto.JwtDecoder
import so.prelude.android.auth.http.ChangePasswordRequestBody
import so.prelude.android.auth.http.JSON_MEDIA_TYPE
import so.prelude.android.auth.http.WIRE_JSON

/**
 * Change the currently-authenticated user's password.
 *
 * Requires the session to carry `prld:pwd:write` — obtain it via
 * [requestStepUp] + [submitStepUpOTP]. Sessions without it surface
 * as [PreludeAuthError.InsufficientScope]. The scope is consumed by
 * the server on success, so a second [changePassword] without a
 * fresh step-up will fail with the same error.
 *
 * On success the SDK drains any in-flight refresh, invalidates the
 * cached access token, and mints a replacement through the in-flight
 * slot so the next mint drops the now-spent `prld:pwd:write` scope;
 * a leaked access token can therefore not change the password again
 * without re-stepping up. A thrown error means the change itself did
 * not land — the cache and refresh token are left as-is so the
 * original (still-scoped) bearer remains usable for a retry.
 *
 * The plaintext is wrapped in [RedactedString] so stack frames and
 * logging can't leak it. JVM `String`s can't be wiped — see
 * [RedactedString] for the caveat.
 *
 * Throws on the request itself:
 *   - [PreludeAuthError.InsufficientScope] when the session lacks
 *     `prld:pwd:write`.
 *   - [PreludeAuthError.InvalidPassword] when the new password fails
 *     the server's policy.
 *   - [PreludeAuthError.BadRequest] when password auth is not
 *     configured / disabled for the app.
 *   - [PreludeAuthError.Forbidden] for `auth_blocked` and other
 *     policy denials.
 *   - [PreludeAuthError.Unauthorized] when the session is expired
 *     and the auto-refresh interceptor cannot recover it.
 *   - [PreludeAuthError.RateLimited] when the per-session bucket is
 *     exhausted.
 *   - [PreludeAuthError.Network] / [PreludeAuthError.Timeout] for
 *     transport failures.
 *   - [PreludeAuthError.InternalServerError] for 5xx.
 *   - [PreludeAuthError.Generic] for any other unmapped server code
 *     (e.g. `not_found` — the SDK does not enumerate this
 *     separately today).
 *
 * Post-success bookkeeping (drain → invalidate → refresh) is
 * best-effort: failures there do not propagate to the caller.
 */
suspend fun PreludeAuthClient.changePassword(newPassword: RedactedString) {
    val body = ChangePasswordRequestBody(password = newPassword.value)

    // Chained deliberately: `body` above stays the only named local holding
    // the plaintext (JVM `String`s can't be wiped — see [RedactedString]).
    val request =
        buildSessionRequest("me/password/reset")
            .method("POST", WIRE_JSON.encodeToString(body).toRequestBody(JSON_MEDIA_TYPE))
            .build()

    // No DPoP on `/me/password/reset`: the route only checks the bearer, so
    // the access token plus `prld:pwd:write` is the whole credential. Don't
    // add the proof back — strict proxies can reject it before the server
    // replies.
    //
    // The `finally` clears the step-up handle on failure too: a leftover
    // challenge is no more useful after a failed reset than a successful one.
    try {
        httpClient.sendExpectingNoBody(
            request = request,
            interceptors = listOf(autoRefreshInterceptor),
        )
    } finally {
        setActiveStepUp(null)
    }

    // Post-success only: on failure the scope is still live server-side.
    refreshAfterClaimChange()
}

/**
 * Whether the current session can call [changePassword] without
 * going through step-up first — i.e. whether its access token
 * already carries `prld:pwd:write`.
 *
 * Call before driving a "change password" UI to decide whether to
 * prompt for step-up. Throws if the session refresh fails; returns
 * `false` when the refreshed token lacks the scope or the claim
 * is missing/malformed.
 */
suspend fun PreludeAuthClient.canChangePassword(): Boolean {
    // Invalidate inside `replace` so the mint reflects current server-side
    // scope, clobbering any cache write a drained racing refresh left behind.
    val user =
        inflightRefresh.replace {
            invalidateCache()
            doRefresh()
        }

    val payload = JwtDecoder.decode(user.accessToken).payload
    val scope =
        (payload["scope"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
            ?: return false
    return scope.split(' ').contains("prld:pwd:write")
}

/**
 * Mint a fresh access token after a server change that alters its
 * claims (a consumed scope, `has_passkey`).
 *
 * Drains any in-flight refresh first: it may have been served before
 * the change, and joining it would cache the stale token. The
 * invalidation runs inside the installed task for the same reason.
 *
 * Best-effort: the change already landed, and the next 401 drives
 * the same refresh. Cancellation still propagates.
 */
internal suspend fun PreludeAuthClient.refreshAfterClaimChange() {
    try {
        inflightRefresh.replace {
            invalidateCache()
            doRefresh()
        }
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        // Non-fatal, see above.
    }
}
