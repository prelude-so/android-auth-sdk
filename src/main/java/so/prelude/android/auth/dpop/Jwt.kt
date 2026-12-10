package so.prelude.android.auth.dpop

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import java.util.Base64

// Caps allocation if a hostile server returns a giant blob. JWTs are ASCII,
// so chars and bytes coincide.
private const val MAX_JWT_CHARS = 8 * 1024

private val strictJson = Json { ignoreUnknownKeys = true }

/**
 * Read the `jti` claim from a compact JWT without verifying the
 * signature (the server issued it).
 *
 * Returns `null` for malformed or oversized tokens or a missing claim,
 * so the interceptor passes the request through unchanged.
 */
internal fun decodeJwtJti(token: String): String? {
    if (token.length > MAX_JWT_CHARS) return null
    val parts = token.split('.')
    if (parts.size != 3) return null
    return try {
        val payload = String(Base64.getUrlDecoder().decode(parts[1]), Charsets.UTF_8)
        val obj = strictJson.parseToJsonElement(payload) as? JsonObject ?: return null
        obj["jti"]?.jsonPrimitive?.contentOrNull
    } catch (_: Exception) {
        null
    }
}
