package so.prelude.android.auth.dpop

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import java.time.Instant
import java.util.Base64
import java.util.UUID

/**
 * Build an RFC 9449 DPoP proof JWT.
 *
 * Header: `{"typ":"dpop+jwt","alg":"ES256","jwk":{kty,crv,x,y}}`.
 * Payload: `{"jti","htm","htu","iat"}` plus optional `nonce`.
 * Signature: ES256 over `base64url(header).base64url(payload)`.
 *
 * @param url the request target URL, used as `htu` verbatim. The caller
 *   shapes it to match RFC 9449 § 4.2 (no query, no fragment) and applies any
 *   `Host:` override; see `dpopHtu(...)` in the http package.
 * @param nonce server-issued freshness token; omit on the first request to a
 *   fresh domain or for one-shot challenge proofs.
 * @param jti unique identifier; pin it to a challenge token's `jti` to prove
 *   ownership in step-up flows, otherwise a random UUID is generated.
 * @param clockSkewMs `serverTime - localTime` in ms, added to `iat` so the
 *   claim lands in the server's frame when the device clock has drifted.
 */
internal fun createDPoPProof(
    key: DPoPKey,
    method: String,
    url: String,
    nonce: String? = null,
    jti: String? = null,
    now: Instant = Instant.now(),
    clockSkewMs: Long = 0L,
): String {
    val jwk = key.exportPublicJwk()

    val header =
        buildJsonObject {
            put("typ", JsonPrimitive("dpop+jwt"))
            put("alg", JsonPrimitive("ES256"))
            put(
                "jwk",
                buildJsonObject {
                    put("kty", JsonPrimitive(jwk["kty"]))
                    put("crv", JsonPrimitive(jwk["crv"]))
                    put("x", JsonPrimitive(jwk["x"]))
                    put("y", JsonPrimitive(jwk["y"]))
                },
            )
        }

    val iatSec = Math.floorDiv(now.toEpochMilli() + clockSkewMs, 1_000L)
    val payload =
        buildJsonObject {
            put("jti", JsonPrimitive(jti ?: UUID.randomUUID().toString()))
            put("htm", JsonPrimitive(method))
            put("htu", JsonPrimitive(url))
            put("iat", JsonPrimitive(iatSec))
            if (nonce != null) put("nonce", JsonPrimitive(nonce))
        }

    return compactES256(header, payload, key)
}

/** Compact ES256 JWS shared by the DPoP and device proofs. */
internal fun compactES256(
    header: JsonObject,
    payload: JsonObject,
    key: DPoPKey,
): String {
    val encoder = Base64.getUrlEncoder().withoutPadding()
    val encodedHeader = encoder.encodeToString(header.toString().toByteArray(Charsets.UTF_8))
    val encodedPayload = encoder.encodeToString(payload.toString().toByteArray(Charsets.UTF_8))
    val signingInput = "$encodedHeader.$encodedPayload"
    val signature = key.signES256(signingInput.toByteArray(Charsets.UTF_8))
    return "$signingInput.${encoder.encodeToString(signature)}"
}
