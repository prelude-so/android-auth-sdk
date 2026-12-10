package so.prelude.android.auth

import kotlinx.coroutines.CancellationException
import okhttp3.Request
import so.prelude.android.auth.dpop.DPoPKey
import so.prelude.android.auth.dpop.createDPoPProof
import so.prelude.android.auth.http.HttpHeader
import so.prelude.android.auth.http.dpopHtu

/*
 * Logout surface for [PreludeAuthClient].
 *
 * Concurrency invariants:
 *
 *   1. Wait for any in-flight refresh before snapshotting the refresh
 *      token, so `/revoke` signs with the post-rotation token. The
 *      drain runs inside the dedup block.
 *
 *   2. Coalesce concurrent callers via [PreludeAuthClient.inflightLogout]
 *      so N parallel `logout()` calls produce one `/revoke` round-trip.
 *      Otherwise the second caller hits "already revoked" and surfaces
 *      a spurious [PreludeAuthError.Unauthorized].
 *
 *   3. Order is **snapshot → wipe → bump → /revoke**. Bumping
 *      [PreludeAuthClient.sessionEpoch] AFTER the wipe is load-
 *      bearing for the resurrection guard: a refresh that read
 *      pre-wipe tokens captured the pre-bump epoch, so its post-
 *      network check bails before persisting into the emptied stores.
 *
 *   4. Wipe local state BEFORE the `/revoke` round-trip, so a failed
 *      server call still leaves the client locally logged out.
 *
 *   5. Best-effort wipe: every store delete is attempted regardless of
 *      earlier failures, then the first captured error is re-thrown
 *      after `/revoke`. The wipe error wins over a `/revoke` failure:
 *      a stale credential left on the device is more dangerous than a
 *      server session its TTL will clear, and the caller needs the
 *      signal to retry.
 */

/**
 * Revoke the current session on the server and wipe every
 * domain-scoped credential this client owns.
 *
 * Local state is wiped *before* `POST /revoke` fires, so a failed server
 * round-trip still leaves the client locally logged out.
 *
 * Concurrent callers share a single round-trip via
 * [PreludeAuthClient.inflightLogout] and observe the same outcome.
 *
 * Errors propagate from two sources, with the **wipe error winning
 * over the `/revoke` error** when both occur:
 *
 *   - `TokenStoreError` / `DPoPKeyStoreError` from the local
 *     wipe — surfaces a partial-state so the caller can retry.
 *   - The standard HTTP error hierarchy (e.g. [PreludeAuthError.Network],
 *     [PreludeAuthError.Timeout], [PreludeAuthError.Unauthorized] for
 *     an already-revoked session) from `/revoke`.
 *
 * No-op on the network side when the client has no DPoP key or refresh
 * token — there's nothing to revoke against. The local wipe still runs.
 */
suspend fun PreludeAuthClient.logout() {
    inflightLogout.runOrJoin {
        // `/revoke` with a spent refresh token is rejected.
        inflightRefresh.joinIfRunning()
        doLogout()
    }
}

/**
 * Snapshot, wipe, bump epoch, then `/revoke` — see invariant (3) in
 * the file header.
 */
private suspend fun PreludeAuthClient.doLogout() {
    // Snapshot before the wipe: `/revoke` must sign with the session's
    // pinned DPoP keypair, but [DPoPInterceptor] would `getOrCreate`
    // against the now-empty store and mint a proof whose `jkt` doesn't
    // match the one the server pinned at login. The reads use
    // `runCatching` so a corrupted entry can't abort the wipe below.
    val dpopKey: DPoPKey? =
        runCatching { keyStore.get(domain) }
            .rethrowingCancellation()
            .getOrNull()
    val dpopNonce: String? =
        runCatching { keyStore.getNonce(domain) }
            .rethrowingCancellation()
            .getOrNull()
    val dpopSkewMs: Long =
        runCatching { keyStore.getClockSkewMs(domain) }
            .rethrowingCancellation()
            .getOrNull() ?: 0L
    val refreshToken: String? =
        runCatching {
            refreshTokenStore.get(domain)?.refreshToken
        }.rethrowingCancellation().getOrNull()

    // Captured, not thrown, so a partial failure doesn't skip `/revoke`.
    val wipeError: Throwable? =
        try {
            clearAllStores()
            null
        } catch (e: Throwable) {
            e
        }

    // Bump AFTER the wipe — see invariant (3).
    sessionEpoch.getAndIncrement()

    // Nothing to revoke against.
    if (dpopKey == null || refreshToken.isNullOrEmpty()) {
        wipeError?.let { throw it }
        return
    }

    // A signing failure is unrecoverable, so skip `/revoke`: the server
    // session expires via TTL.
    val request =
        runCatching {
            buildRevokeRequest(dpopKey, dpopNonce, dpopSkewMs, refreshToken)
        }.rethrowingCancellation().getOrNull()
            ?: run {
                wipeError?.let { throw it }
                return
            }

    // The wipe error wins over a revoke failure — invariant (5).
    val revokeError =
        runCatching {
            httpClient.sendExpectingNoBody(request)
        }.rethrowingCancellation().exceptionOrNull()

    wipeError?.let { throw it }
    revokeError?.let { throw it }
}

/**
 * Build the `POST /v1/session/revoke` request, signed inline against
 * the snapshotted DPoP key and nonce. Bypasses [DPoPInterceptor]
 * because by the time we get here the keystore is empty, and the
 * interceptor would mint a fresh keypair whose `jkt` doesn't match the
 * one the server pinned at login.
 */
private fun PreludeAuthClient.buildRevokeRequest(
    dpopKey: DPoPKey,
    dpopNonce: String?,
    dpopSkewMs: Long,
    refreshToken: String,
): Request {
    val request =
        buildSessionRequest("revoke")
            .header(HttpHeader.REFRESH_TOKEN, refreshToken)
            .build()

    val proof =
        createDPoPProof(
            key = dpopKey,
            method = request.method,
            url = dpopHtu(request, hostOverride),
            nonce = dpopNonce,
            clockSkewMs = dpopSkewMs,
        )
    return request.newBuilder().header(HttpHeader.DPOP, proof).build()
}

/**
 * `runCatching` also catches [CancellationException]; this rethrows it
 * so chaining to [Result.getOrNull] doesn't swallow cancellation.
 */
private fun <T> Result<T>.rethrowingCancellation(): Result<T> = onFailure { if (it is CancellationException) throw it }

/**
 * Delete every domain-scoped credential this client owns: DPoP
 * keypair, DPoP nonce, refresh token, access-token cache.
 *
 * Best-effort — every delete is attempted regardless of earlier
 * failures, then the first captured error is re-thrown.
 */
internal fun PreludeAuthClient.clearAllStores() {
    var firstError: Throwable? = null

    fun attempt(body: () -> Unit) {
        try {
            body()
        } catch (e: Throwable) {
            if (firstError == null) firstError = e
        }
    }

    // [AndroidKeystoreStore.delete] also wipes the per-domain nonce and
    // clock skew, but a failing keystore op would skip that; the explicit
    // deletes below are no-ops on the success path.
    attempt { keyStore.delete(domain) }
    attempt { keyStore.deleteNonce(domain) }
    attempt { keyStore.deleteClockSkewMs(domain) }
    attempt { refreshTokenStore.delete(domain) }
    attempt { accessTokenCache.clear(domain) }
    // Wipe per-host cookies: the jar buckets by request URL host, which
    // diverges from [domain] whenever `hostOverride` is set. Without this,
    // the next login would see markers from the revoked session.
    attempt { httpClient.cookieJar?.clear(baseUrl.host.lowercase()) }
    // A stale step-up challenge must not survive logout. In-memory and
    // can't throw, so it lives outside `attempt`.
    setActiveStepUp(null)
    sealed = false

    firstError?.let { throw it }
}
