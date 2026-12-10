package so.prelude.android.auth.store

import android.content.Context
import android.content.SharedPreferences

private const val PREFS_FILE = "so.prelude.auth.access"

/**
 * Per-domain persistent backing for [AccessTokenCache].
 *
 * The cache owns JSON encoding and the storage-before-memory ordering
 * invariant; this is just opaque key/value storage.
 */
internal interface AccessTokenStorage {
    /** Read the persisted blob for [domain], or `null` if none. */
    fun read(domain: String): String?

    /**
     * Persist [blob] for [domain]. Implementations throw
     * [TokenStoreError.StorageFailure] when the underlying
     * backend rejects the write so [AccessTokenCache] can preserve its
     * pre-call in-memory state.
     */
    fun write(
        domain: String,
        blob: String,
    )

    /**
     * Remove the entry for [domain]. A missing entry is a no-op (no
     * throw). Implementations throw
     * [TokenStoreError.StorageFailure] for any other failure.
     */
    fun delete(domain: String)
}

/**
 * Production [AccessTokenStorage] backed by app-private
 * [SharedPreferences].
 *
 * Plaintext is acceptable: the access token alone is useless without the
 * non-extractable DPoP keypair in the AndroidKeystore, and the per-app sandbox
 * prevents cross-app reads.
 *
 * Writes use [SharedPreferences.Editor.commit] rather than `apply()` so a
 * backend rejection propagates as [TokenStoreError.StorageFailure]; the cache
 * relies on it for the storage-before-memory ordering invariant.
 */
internal class SharedPreferencesAccessTokenStorage(
    context: Context,
) : AccessTokenStorage {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_FILE, Context.MODE_PRIVATE)

    override fun read(domain: String): String? = prefs.getString(domain, null)

    override fun write(
        domain: String,
        blob: String,
    ) {
        val ok =
            try {
                prefs.edit().putString(domain, blob).commit()
            } catch (e: Exception) {
                throw TokenStoreError.StorageFailure(e)
            }
        if (!ok) {
            throw TokenStoreError.StorageFailure(
                IllegalStateException("SharedPreferences.commit() returned false"),
            )
        }
    }

    override fun delete(domain: String) {
        // `remove` on a missing key is a no-op for SharedPreferences and
        // `commit()` still returns true — matches the protocol contract.
        val ok =
            try {
                prefs.edit().remove(domain).commit()
            } catch (e: Exception) {
                throw TokenStoreError.StorageFailure(e)
            }
        if (!ok) {
            throw TokenStoreError.StorageFailure(
                IllegalStateException("SharedPreferences.commit() returned false"),
            )
        }
    }
}
