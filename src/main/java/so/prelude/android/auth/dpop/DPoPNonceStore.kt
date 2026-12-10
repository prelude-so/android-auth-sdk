package so.prelude.android.auth.dpop

import android.content.Context
import android.content.SharedPreferences

private const val PREFS_FILE = "so.prelude.auth.dpop-nonce"

/**
 * Per-domain DPoP nonce storage.
 *
 * Persisted in plaintext in app-private [SharedPreferences]: the nonce is a
 * freshness token that is useless without the DPoP keypair in the
 * AndroidKeystore.
 *
 * Persistence is a cold-start optimisation: replaying the last nonce after a
 * restart usually lets the server skip its `use_dpop_nonce` 401 challenge. A
 * lost write only costs the normal challenge/retry.
 *
 * No locking: [SharedPreferences] writes are per-key atomic and last-write-wins.
 */
internal class DPoPNonceStore(
    context: Context,
) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_FILE, Context.MODE_PRIVATE)

    fun get(domain: String): String? = prefs.getString(domain, null)

    /**
     * `apply()` rather than `commit()`: the in-memory map updates
     * synchronously, and a lost disk write only costs one extra 401 round-trip.
     *
     * An empty [nonce] is normalised to a [delete]: "no nonce" has a single
     * representation.
     */
    fun set(
        domain: String,
        nonce: String,
    ) {
        if (nonce.isEmpty()) {
            delete(domain)
            return
        }
        prefs.edit().putString(domain, nonce).apply()
    }

    fun delete(domain: String) {
        prefs.edit().remove(domain).apply()
    }
}
