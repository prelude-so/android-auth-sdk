package so.prelude.android.auth

import kotlinx.serialization.encodeToString
import okhttp3.RequestBody.Companion.toRequestBody
import so.prelude.android.auth.http.ChallengeTokenResponse
import so.prelude.android.auth.http.JSON_MEDIA_TYPE
import so.prelude.android.auth.http.LoginWithPasswordRequestBody
import so.prelude.android.auth.http.WIRE_JSON

/**
 * Log in with an email identifier and a password.
 *
 * Two-step credential exchange, as with OTP:
 *
 *   1. `POST /login/email/password` (unauthenticated, no DPoP: no
 *      session keypair exists yet) returns a short-lived single-use
 *      `challenge_token`.
 *   2. [finalizeLogin] exchanges it on `/login/finalize` (DPoP-signed),
 *      binding the tokens to the device keypair.
 *
 * Dispatcher failures from a configured [PreludeSignalsDispatcher] are
 * logged; the login proceeds without `dispatch_id`.
 *
 * Distinguishes [PreludeAuthError.InvalidPassword] (failed the server's
 * policy) from [PreludeAuthError.Unauthorized] (bad credentials), and
 * surfaces [PreludeAuthError.MissingChallengeToken] when the server
 * returns a 200 without the token. Other HTTP-layer errors propagate
 * verbatim: [PreludeAuthError.BadRequest], [PreludeAuthError.RateLimited],
 * [PreludeAuthError.Forbidden] (`auth_blocked`),
 * [PreludeAuthError.InvalidChallengeToken] (from `/login/finalize`),
 * [PreludeAuthError.Network] / [PreludeAuthError.Timeout], and
 * [PreludeAuthError.Generic] for unmapped server codes.
 *
 * The SDK never persists the password. On the JVM the plaintext lives in
 * several immutable [String] copies until garbage collection; the
 * [RedactedString] wrapper only prevents accidental `toString` / log
 * leakage.
 *
 * A concurrent [logout] mid-call surfaces as
 * [PreludeAuthError.Unauthorized] (the [PreludeAuthClient.sessionEpoch]
 * guard in [finalizeLogin]).
 */
suspend fun PreludeAuthClient.loginWithPassword(options: LoginWithPasswordOptions): PreludeUser {
    val dispatchId = dispatchSignalsIfConfigured()

    val body =
        LoginWithPasswordRequestBody(
            identifier = options.identifier,
            password = options.password.value,
            dispatchId = dispatchId,
        )

    // Encoded inline so `body` stays the only named local holding the plaintext.
    val request =
        buildSessionRequest("login/email/password")
            .method("POST", WIRE_JSON.encodeToString(body).toRequestBody(JSON_MEDIA_TYPE))
            .build()

    val (response, _) =
        httpClient.sendJson(
            request = request,
            deserializer = ChallengeTokenResponse.serializer(),
            // A DPoP proof here would leak the device's `jkt` into the anti-fraud
            // audit log against an unauthenticated identity.
            interceptors = emptyList(),
        )

    val challengeToken = response.challengeToken
    if (challengeToken.isNullOrEmpty()) {
        throw PreludeAuthError.MissingChallengeToken(
            "Missing challenge token from password login response",
        )
    }

    return finalizeLogin(challengeToken)
}
