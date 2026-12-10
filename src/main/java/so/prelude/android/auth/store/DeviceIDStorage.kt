package so.prelude.android.auth.store

import android.content.Context
import android.content.SharedPreferences

private const val PREFS_FILE = "so.prelude.auth.device_id"

/**
 * Per-domain persistent backing for [DeviceIDStore]: opaque key/value, parallel
 * to [AccessTokenStorage] and [RefreshTokenStorage].
 */
internal interface DeviceIDStorage {
    fun read(domain: String): String?

    fun write(
        domain: String,
        value: String,
    )
}

/**
 * Production [DeviceIDStorage] backed by app-private
 * [SharedPreferences].
 *
 * The id is non-secret but its stability matters: the backend correlates
 * requests from this install by it. Plaintext is fine.
 *
 * Writes use [SharedPreferences.Editor.commit] so a rejection surfaces as
 * [TokenStoreError.StorageFailure]; a silently dropped write would let two
 * callers diverge on the id.
 */
internal class SharedPreferencesDeviceIDStorage(
    context: Context,
) : DeviceIDStorage {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_FILE, Context.MODE_PRIVATE)

    override fun read(domain: String): String? = prefs.getString(domain, null)

    override fun write(
        domain: String,
        value: String,
    ) {
        val ok =
            try {
                prefs.edit().putString(domain, value).commit()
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
