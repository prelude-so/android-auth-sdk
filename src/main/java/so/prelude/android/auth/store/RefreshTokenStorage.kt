package so.prelude.android.auth.store

import android.content.Context
import android.content.SharedPreferences

private const val PREFS_FILE = "so.prelude.auth.refresh"

/**
 * Per-domain persistent backing for [RefreshTokenStore].
 *
 * Parallel to [AccessTokenStorage]: opaque key/value storage with no JSON or
 * domain-model awareness.
 */
internal interface RefreshTokenStorage {
    /** Read the persisted blob for [domain], or `null` if none. */
    fun read(domain: String): String?

    /**
     * Persist [blob] for [domain]. Implementations throw
     * [TokenStoreError.StorageFailure] when the underlying
     * backend rejects the write so [RefreshTokenStore] can preserve
     * its caller-visible "either fully wrote or did nothing"
     * contract.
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
 * Production [RefreshTokenStorage] backed by app-private
 * [SharedPreferences].
 *
 * Stored in a dedicated prefs file (`so.prelude.auth.refresh`), apart from
 * the access-token cache's keys.
 *
 * Plaintext is acceptable for the same reason as the access token: the refresh
 * token alone is useless without the non-extractable DPoP keypair in the
 * AndroidKeystore, and the per-app sandbox prevents cross-app reads.
 *
 * Writes use [SharedPreferences.Editor.commit] rather than `apply()` so a
 * backend rejection propagates as [TokenStoreError.StorageFailure]; otherwise a
 * refresh could rotate the server-side token while the device keeps a stale
 * record (next refresh: 401, hard logout).
 */
internal class SharedPreferencesRefreshTokenStorage(
    context: Context,
) : RefreshTokenStorage {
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
