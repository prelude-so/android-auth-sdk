package so.prelude.android.auth

import kotlinx.serialization.encodeToString
import okhttp3.RequestBody.Companion.toRequestBody
import so.prelude.android.auth.http.DeviceProofInterceptor
import so.prelude.android.auth.http.FinalizeLoginRequestBody
import so.prelude.android.auth.http.HttpHeader
import so.prelude.android.auth.http.JSON_MEDIA_TYPE
import so.prelude.android.auth.http.RefreshTokenResponse
import so.prelude.android.auth.http.WIRE_JSON
import so.prelude.android.auth.store.RefreshTokenRecord

/**
 * Exchange a challenge token for an access token, persist the issued
 * refresh token, and return the authenticated user. Shared by every
 * login surface.
 *
 * The rotated refresh token is written **before** the access token, as
 * in refresh.
 *
 * The [PreludeAuthClient.sessionEpoch] guard pairs with the one in
 * [doRefresh]: it is re-checked after the network call and JWT decode
 * but **before** any store mutation. A [logout] mid-flight surfaces as
 * [PreludeAuthError.Unauthorized] instead of resurrecting a revoked
 * session.
 *
 * @param codeVerifier PKCE verifier matching the `code_challenge`
 *   sent at the start of the flow; `null` when the flow didn't bind
 *   one.
 * @param startEpoch [PreludeAuthClient.sessionEpoch] observed when the
 *   surrounding flow began; defaults to capture at entry. Multi-hop
 *   flows ([migrate]) pass the value captured before their FIRST hop,
 *   so a logout that completes between the hops — invisible to a
 *   capture made here — still fails the re-check below.
 */
internal suspend fun PreludeAuthClient.finalizeLogin(
    challengeToken: String,
    codeVerifier: String? = null,
    startEpoch: Long = sessionEpoch.get(),
): PreludeUser {
    // Carry over a refresh token from a previous session, if any, so the
    // server can revoke that session once the new one is established and
    // avoid leaving it dangling across a re-login. Captured before the
    // round-trip, since the response rotates the stored token below.
    val previousRefreshToken = refreshTokenStore.get(domain)?.refreshToken

    val finalizeBody =
        WIRE_JSON.encodeToString(
            FinalizeLoginRequestBody(
                challengeToken = challengeToken,
                codeVerifier = codeVerifier,
            ),
        )
    val requestBuilder =
        buildSessionRequest("login/finalize")
            .method("POST", finalizeBody.toRequestBody(JSON_MEDIA_TYPE))
    if (!previousRefreshToken.isNullOrEmpty()) {
        requestBuilder.header(HttpHeader.REFRESH_TOKEN, previousRefreshToken)
    }
    val request = requestBuilder.build()

    val (body, http) =
        httpClient.sendJson(
            request = request,
            deserializer = RefreshTokenResponse.serializer(),
            interceptors = deviceProofInterceptors(DeviceProofInterceptor.Mode.Login, challengeToken) + dpopInterceptor,
        )

    if (body.accessToken.isEmpty()) {
        // `Generic`, not `RefreshFailed`: this isn't a refresh.
        throw PreludeAuthError.Generic(
            code = "missing_access_token",
            displayMessage = "login/finalize response did not include an access token",
        )
    }

    if (sessionEpoch.get() != startEpoch) {
        throw PreludeAuthError.Unauthorized("session revoked during login")
    }

    // `/login/finalize` returns the token in the `X-Refresh-Token` header, not the body.
    val refreshToken = http.headers[HttpHeader.REFRESH_TOKEN]
    if (!refreshToken.isNullOrEmpty()) {
        val refreshExpiresAt = http.headers[HttpHeader.REFRESH_TOKEN_EXPIRES_AT]
        refreshTokenStore.set(
            domain = domain,
            record =
                RefreshTokenRecord(
                    refreshToken = refreshToken,
                    refreshTokenExpiresAt = refreshExpiresAt,
                ),
        )
    }

    // Validate the access token before persisting it: a malformed JWT in
    // the cache would make refresh()'s fast path throw on it forever.
    // The shared decoder reports any malformed JWT as
    // [InvalidChallengeToken], so re-map it — the challenge token was fine.
    val user =
        try {
            makeUser(body.accessToken)
        } catch (_: PreludeAuthError.InvalidChallengeToken) {
            throw PreludeAuthError.Generic(
                code = "invalid_access_token",
                displayMessage = "login/finalize returned a malformed access token",
            )
        }

    storeAccessToken(
        accessToken = body.accessToken,
        serverExpiresAt = body.expiresAt,
        timeDiffSec = http.timeDiffSec,
    )

    return user
}
