package so.prelude.android.auth.store

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json

private val storeJson = Json { ignoreUnknownKeys = true }

/**
 * Persistent store for refresh tokens, scoped by Prelude domain.
 *
 * Stateless on purpose: refresh tokens are read at most twice per session, so
 * a cache would add complexity for no gain.
 *
 * Contract: only `finalizeLogin` and `refresh()` write to this store; only
 * `logout()` deletes from it. Other call sites that see an `X-Refresh-Token`
 * response header leave it alone, keeping the lifecycle reviewable in one place.
 */
internal class RefreshTokenStore(
    private val storage: RefreshTokenStorage,
) {
    /**
     * Stored record for [domain], or `null` when none is persisted
     * or the blob can't be decoded.
     *
     * A corrupt blob is treated as "no record": the only recovery is a fresh
     * login, same as a missing row.
     */
    fun get(domain: String): RefreshTokenRecord? {
        val blob = storage.read(domain) ?: return null
        return try {
            storeJson.decodeFromString(RefreshTokenRecord.serializer(), blob)
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Persist [record] for [domain]. Throws
     * [TokenStoreError.CodecFailure] if the record can't be
     * encoded (impossible for the current schema — guard against a
     * future field with a non-default serializer) and
     * [TokenStoreError.StorageFailure] when the backend
     * refuses the write.
     */
    fun set(
        domain: String,
        record: RefreshTokenRecord,
    ) {
        val blob =
            try {
                storeJson.encodeToString(RefreshTokenRecord.serializer(), record)
            } catch (e: SerializationException) {
                throw TokenStoreError.CodecFailure("encode failed", e)
            }
        storage.write(domain, blob)
    }

    /**
     * Remove the entry for [domain]. A missing entry is a no-op.
     * Throws [TokenStoreError.StorageFailure] on any other
     * backend failure.
     */
    fun delete(domain: String) {
        storage.delete(domain)
    }
}
