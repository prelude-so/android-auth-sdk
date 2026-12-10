package so.prelude.android.auth

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import okhttp3.RequestBody.Companion.toRequestBody
import so.prelude.android.auth.crypto.JwtDecoder
import so.prelude.android.auth.http.ChallengeDPoPInterceptor
import so.prelude.android.auth.http.ChallengeTokenResponse
import so.prelude.android.auth.http.DeviceProofInterceptor
import so.prelude.android.auth.http.JSON_MEDIA_TYPE
import so.prelude.android.auth.http.StepUpOTPCheckRequestBody
import so.prelude.android.auth.http.StepUpRequestBody
import so.prelude.android.auth.http.StepUpRequestResponse
import so.prelude.android.auth.http.WIRE_JSON

/*
 * Step-up surface for [PreludeAuthClient].
 *
 * [requestStepUp] does NOT fire `POST /otp` on its own: the caller
 * decides when delivery happens via [sendStepUpOTP], so a `review`
 * flow gets no unsolicited code. The [PreludeStepUpChallenge] handle
 * is a value the caller passes back in; the client holds no per-flow
 * state.
 *
 * On `bad_check_code` the original challenge handle stays usable up to
 * the server's bucket limit. Any other failure means the challenge is
 * dead — recover via [requestStepUp].
 */

internal const val COMPLETED_STEP = "completed"

// MARK: - Public entry points

/**
 * Initiate a step-up authentication flow for [scope].
 *
 * Posts to `/stepup/request` with the caller's authenticated session
 * (DPoP + auto-refresh). Returns a [PreludeStepUpChallenge] handle —
 * pass it to [sendStepUpOTP] to trigger code delivery, then to
 * [submitStepUpOTP] to verify.
 *
 * Multiple in-flight step-ups on one client are supported; each
 * caller holds its own challenge value.
 *
 * [metadata] is forwarded verbatim to the server's step-up audit
 * hook. Server caps apply (max 5 keys, 12-char keys, 32-char
 * values); a violation surfaces as [PreludeAuthError.BadRequest].
 *
 * Throws [PreludeAuthError.MissingChallengeToken] when the server
 * returns a `continue` / `review` status without the promised
 * token, [PreludeAuthError.InvalidChallengeToken] when the token is
 * malformed or carries an unrecognised status, and
 * [PreludeAuthError.Forbidden] for `scope_not_allowed`. A
 * `block` status returns a non-throwing [PreludeStepUpChallenge] with
 * [PreludeStepUpStatus.BLOCKED] — UIs typically branch on that rather
 * than treating it as an exception.
 */
suspend fun PreludeAuthClient.requestStepUp(
    scope: String,
    metadata: Map<String, String>? = null,
): PreludeStepUpChallenge {
    val dispatchId = dispatchSignalsIfConfigured()

    val payload =
        WIRE_JSON.encodeToString(
            StepUpRequestBody(scope = scope, metadata = metadata, dispatchId = dispatchId),
        )
    val request =
        buildSessionRequest("stepup/request")
            .method("POST", payload.toRequestBody(JSON_MEDIA_TYPE))
            .build()

    val (body, http) =
        httpClient.sendJson(
            request = request,
            deserializer = StepUpRequestResponse.serializer(),
            interceptors = listOf(autoRefreshInterceptor, dpopInterceptor),
        )

    val status =
        PreludeStepUpStatus.fromWire(body.status)
            ?: throw PreludeAuthError.Generic(
                code = "unknown_stepup_status",
                displayMessage = "Server returned an unknown step-up status: ${body.status}",
            )

    if (status == PreludeStepUpStatus.BLOCKED) {
        return PreludeStepUpChallenge
            .blocked(requestedScope = scope)
            .also(::setActiveStepUp)
    }

    val challengeToken = body.challengeToken
    if (challengeToken.isNullOrEmpty()) {
        // `continue` / `review` without a token is a server contract violation.
        throw PreludeAuthError.MissingChallengeToken(
            "Missing challenge token from stepup/request response",
        )
    }

    val challenge =
        decodeChallenge(
            token = challengeToken,
            status = status,
            scope = scope,
            timeDiffSec = http.timeDiffSec,
            passkeyAssertionOptions = body.publicKeyCredentialRequestOptions,
        )

    if (challenge.currentStep == COMPLETED_STEP) {
        // `/stepup/request` only emits flows needing at least one
        // verification step, so an already-completed challenge is a server
        // contract violation, not a handle the caller can use.
        throw PreludeAuthError.InvalidChallengeToken(
            "stepup/request returned an already-completed challenge",
        )
    }

    setActiveStepUp(challenge)
    return challenge
}

/**
 * Trigger OTP delivery (`POST /otp`) for an in-flight step-up
 * [challenge].
 *
 * Call this when [challenge] sits at an OTP-delivery step
 * (`verify_email` / `verify_sms`) so the user receives the code.
 * Caller-driven on purpose — the UI decides when delivery fires
 * (e.g., not until the user lands on the code-entry screen, or to
 * support a "resend code" button).
 *
 * Unauthenticated: the challenge token in the body identifies the
 * caller; no DPoP. When a [signalsDispatcher] is configured the
 * helper attaches a fresh `dispatch_id` so anti-fraud signals are
 * carried — same shape as the OTP-login path.
 *
 * Throws [PreludeAuthError.InvalidChallengeToken] if [challenge]
 * is blocked (carries no token).
 */
suspend fun PreludeAuthClient.sendStepUpOTP(challenge: PreludeStepUpChallenge) {
    if (challenge.token.isEmpty()) {
        // Blocked challenges carry no token; a server 400 would obscure the cause.
        throw PreludeAuthError.InvalidChallengeToken(
            "Cannot send OTP for a blocked step-up challenge",
        )
    }

    sendOTP(challenge.token)
}

/**
 * Submit an OTP [code] for [challenge].
 *
 * Returns the next [PreludeStepUpChallenge] for multi-step flows, or
 * `null` once the flow has completed and the session has been
 * refreshed with the granted scope. For a multi-step flow whose next
 * step is also OTP delivery, the caller must invoke [sendStepUpOTP]
 * on the returned handle to trigger the next code.
 *
 * On a `bad_check_code` rejection the original [challenge] stays
 * usable up to the server's bucket limit — re-call with a corrected
 * code. On any other error the challenge is dead; recover via
 * [requestStepUp].
 *
 * Throws [PreludeAuthError.InvalidOTPCode] for a wrong / expired
 * code, [PreludeAuthError.InvalidChallengeToken] when [challenge]
 * is blocked or already expired (the server would reject an expired
 * challenge as `bad_check_code`, indistinguishable from a wrong
 * code, so we catch it locally to give the UI a cleaner "expired,
 * request a fresh one" signal), and
 * [PreludeAuthError.MissingChallengeToken] if `/otp/check` returns
 * a 200 without an advanced token (server contract violation).
 *
 * Logout-during-completion races funnel through [doRefresh]'s
 * session-epoch guard and surface as
 * [PreludeAuthError.Unauthorized] — the post-completion refresh
 * detects the wiped stores and bails.
 */
suspend fun PreludeAuthClient.submitStepUpOTP(
    challenge: PreludeStepUpChallenge,
    code: String,
): PreludeStepUpChallenge? {
    if (challenge.token.isEmpty()) {
        // Blocked challenges carry no token; a server 400 would obscure the cause.
        throw PreludeAuthError.InvalidChallengeToken(
            "Cannot submit a blocked step-up challenge",
        )
    }

    // Local expiry guard: the server rejects an expired challenge as
    // `bad_check_code`, indistinguishable from a wrong code.
    if (challenge.expiresAt < clock().epochSecond) {
        throw PreludeAuthError.InvalidChallengeToken(
            "Step-up challenge expired; call requestStepUp(scope:) again",
        )
    }

    val payload =
        WIRE_JSON.encodeToString(
            StepUpOTPCheckRequestBody(code = code, challengeToken = challenge.token),
        )
    val request =
        buildSessionRequest("otp/check")
            .method("POST", payload.toRequestBody(JSON_MEDIA_TYPE))
            .build()

    // No bearer, so no auto-refresh; DPoP is bound to the challenge's `jti`.
    val (body, http) =
        httpClient.sendJson(
            request = request,
            deserializer = ChallengeTokenResponse.serializer(),
            interceptors =
                deviceProofInterceptors(DeviceProofInterceptor.Mode.StepUp, challenge.token) +
                    listOf(
                        ChallengeDPoPInterceptor(
                            keyStore = keyStore,
                            domain = domain,
                            challengeToken = challenge.token,
                            hostOverride = hostOverride,
                        ),
                    ),
        )

    val advanced = body.challengeToken
    if (advanced.isNullOrEmpty()) {
        throw PreludeAuthError.MissingChallengeToken(
            "Missing challenge token from otp/check response",
        )
    }

    val next =
        decodeChallenge(
            token = advanced,
            // Status carries forward from the original challenge: the
            // server only switches us off `continue` via a fresh
            // `/stepup/request`, never via `/otp/check`.
            status = challenge.status,
            scope = challenge.requestedScope,
            timeDiffSec = http.timeDiffSec,
            // A multi-step flow whose next step is `verify_passkey`
            // carries fresh assertion options.
            passkeyAssertionOptions = body.publicKeyCredentialRequestOptions,
        )

    if (next.currentStep == COMPLETED_STEP) {
        // [refreshAfterStepUp] rather than [refresh]: a vanilla refresh in
        // the inflight slot would mint an unscoped token and lose the granted
        // scope. Clear the handle either way — the challenge is spent
        // server-side even when the refresh fails.
        try {
            refreshAfterStepUp(advanced)
        } finally {
            setActiveStepUp(null)
        }
        return null
    }

    setActiveStepUp(next)
    return next
}

// MARK: - Internals

/**
 * Drain any in-flight refresh, then run a scoped refresh that
 * carries the just-issued challenge token.
 *
 * The drain inside [Inflight.replace] is load-bearing: a vanilla
 * refresh in the slot would mint an UNSCOPED access token and lose the
 * granted scope.
 */
internal suspend fun PreludeAuthClient.refreshAfterStepUp(challengeToken: String): PreludeUser =
    inflightRefresh.replace {
        // Invalidate INSIDE the installed task: from outside, the cache write
        // of a racing vanilla refresh would leak an UNSCOPED token to a
        // sibling [refresh]'s cache fast-path.
        invalidateCache()
        doRefresh(stepUpToken = challengeToken)
    }

/**
 * Decode a challenge JWT into a [PreludeStepUpChallenge].
 *
 * The signature is not verified (the server issued the token); only
 * the custom claims (`challenge_id`, `current_step`) and `exp` are
 * unpacked.
 *
 * Throws [PreludeAuthError.InvalidChallengeToken] for a missing /
 * malformed `challenge_id`.
 */
internal fun PreludeAuthClient.decodeChallenge(
    token: String,
    status: PreludeStepUpStatus,
    scope: String,
    timeDiffSec: Long,
    passkeyAssertionOptions: JsonObject? = null,
): PreludeStepUpChallenge {
    val jwt = JwtDecoder.decode(token)
    val payload = jwt.payload
    val challengeId =
        payload.stringField("challenge_id")
            ?: throw PreludeAuthError.InvalidChallengeToken(
                "Challenge token is missing `challenge_id`",
            )

    return PreludeStepUpChallenge(
        status = status,
        challengeId = challengeId,
        currentStep = payload.stringField("current_step"),
        requestedScope = scope,
        token = token,
        // Server `exp` shifted by the observed clock skew so the local expiry
        // guard can compare against the device clock. [Long.MIN_VALUE] when
        // `exp` is missing (older token shapes), so the guard fires whatever
        // the device clock reads; a skew-adjusted 0L would not.
        expiresAt = jwt.claims.exp?.let { it + timeDiffSec } ?: Long.MIN_VALUE,
        passkeyAssertionOptions = passkeyAssertionOptions,
    )
}

private fun JsonObject.stringField(name: String): String? = (get(name) as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
