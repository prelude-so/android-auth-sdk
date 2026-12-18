package so.prelude.android.auth.lock

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import so.prelude.android.auth.PreludeAuthError
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.SecretKey
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * The biometric key, alone or as a shortcut past the passcode.
 *
 * Biometrics-only mode keeps a [LockMarker] next to the key. The
 * marker has no biometric protection, so a new fingerprint, which
 * invalidates the key, leaves it in place: the lock stays on and the
 * unlock throws [PreludeAuthError.LockedOut]. Only [disable] and
 * [replaceWithPasscode] clear it.
 */
internal class BiometricShortcut(
    private val keys: BiometricKeys,
    private val marker: LockMarker,
    private val isAvailable: () -> Boolean,
    private val hasPasscode: () -> Boolean,
) {
    val isEnabled: Boolean
        get() = keys.exists()

    /** Set while biometrics are, or were armed as, the only way in. */
    val hasMarker: Boolean
        get() = marker.isSet()

    /** The marker is set and there is no passcode. */
    val isBiometricsOnly: Boolean
        get() = !hasPasscode() && hasMarker

    /**
     * Arms the key. Without a passcode this throws, so there is always
     * a way in, unless [withoutPasscode] is set: biometrics then become
     * the only way in, and the marker goes in first, so a crash before
     * the key leaves the lock on, never off.
     */
    fun enable(withoutPasscode: Boolean) {
        val biometricsOnly = !hasPasscode()
        if (biometricsOnly && !withoutPasscode) {
            throw PreludeAuthError.LockUnavailable("Set a passcode before enabling biometrics")
        }
        if (!isAvailable()) {
            throw PreludeAuthError.LockUnavailable("No enrolled biometrics, or androidx.biometric is missing")
        }
        val markerAdded = biometricsOnly && !marker.isSet()
        if (markerAdded) marker.set()
        try {
            keys.delete()
            keys.create()
        } catch (e: Exception) {
            // Only a marker this call wrote is withdrawn; one already
            // there guards a lock that was on before.
            if (markerAdded) marker.clear()
            throw e as? PreludeAuthError ?: PreludeAuthError.LockUnavailable("Cannot create a lock key: ${e.message}")
        }
    }

    /** The key goes first, so a failure leaves the lock on. */
    fun disable() {
        keys.delete()
        marker.clear()
    }

    /** Removes the passcode with [clearPasscode], then the key, then the marker. */
    fun wipe(clearPasscode: () -> Unit) {
        clearPasscode()
        disable()
    }

    /**
     * Swaps biometrics-only mode, if on, for a passcode. The key and
     * the marker go only once [storePasscode] returns: if it throws,
     * biometrics-only mode keeps working.
     */
    fun replaceWithPasscode(storePasscode: () -> Unit) {
        storePasscode()
        keys.delete()
        marker.clear()
    }

    /**
     * In biometrics-only mode a missing or invalidated key throws
     * [PreludeAuthError.LockedOut]: nothing else opens the lock. A
     * cancel, a lockout or any other prompt error throws
     * [PreludeAuthError.LockUnavailable] and can be retried. The
     * marker is never touched here.
     */
    suspend fun verify(prompt: suspend (Cipher) -> Unit) {
        val biometricsOnly = isBiometricsOnly

        fun gone(message: String): PreludeAuthError =
            if (biometricsOnly) {
                PreludeAuthError.LockedOut("$message; sign in again")
            } else {
                PreludeAuthError.LockUnavailable("$message — enable the shortcut again")
            }

        val cipher =
            try {
                keys.cipher()
                    ?: if (biometricsOnly) {
                        throw gone("The biometric key is gone")
                    } else {
                        throw PreludeAuthError.LockUnavailable("The biometric shortcut is not enabled")
                    }
            } catch (e: KeyPermanentlyInvalidatedException) {
                // The key can never open again; the marker stays.
                keys.delete()
                throw gone("Biometrics changed")
            } catch (e: GeneralSecurityException) {
                throw PreludeAuthError.LockUnavailable("Cannot use the biometric key: ${e.message}")
            }
        prompt(cipher)
    }
}

/** The Keystore key the prompt unlocks. */
internal interface BiometricKeys {
    fun exists(): Boolean

    fun create()

    fun delete()

    /**
     * A cipher ready for the prompt, or `null` when the key is gone.
     * Throws [KeyPermanentlyInvalidatedException] after an enrollment
     * change.
     */
    fun cipher(): Cipher?
}

/** Persistent flag: biometrics are the only way in. Fails closed. */
internal interface LockMarker {
    fun isSet(): Boolean

    fun set()

    fun clear()
}

internal class KeystoreBiometricKeys(
    private val keyStore: KeyStore,
    private val alias: String,
) : BiometricKeys {
    override fun exists(): Boolean = keyStore.containsAlias(alias)

    override fun create() {
        val spec =
            KeyGenParameterSpec
                .Builder(alias, KeyProperties.PURPOSE_ENCRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .apply {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    } else {
                        @Suppress("DEPRECATION")
                        setUserAuthenticationValidityDurationSeconds(-1)
                    }
                }.build()
        generateKey(spec)
    }

    override fun delete() {
        keyStore.deleteEntry(alias)
    }

    override fun cipher(): Cipher? {
        val key = keyStore.getKey(alias, null) as? SecretKey ?: return null
        return Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
    }
}

/**
 * A file under [Context.getNoBackupFilesDir]: Auto Backup skips that
 * directory, so the marker never reaches another device, where the
 * Keystore key would be missing anyway.
 */
internal class NoBackupLockMarker(
    context: Context,
    domain: String,
) : LockMarker {
    private val file =
        File(File(context.applicationContext.noBackupFilesDir, DIRECTORY), "biometrics-only.${hash(domain)}")

    /** An unreadable file system counts as set. */
    override fun isSet(): Boolean =
        try {
            file.exists()
        } catch (e: SecurityException) {
            true
        }

    override fun set() {
        try {
            file.parentFile?.mkdirs()
            // Synced, so a crash right after cannot lose it.
            FileOutputStream(file).use {
                it.write(1)
                it.fd.sync()
            }
        } catch (e: IOException) {
            throw PreludeAuthError.LockUnavailable("Cannot store the biometrics-only marker: ${e.message}")
        } catch (e: SecurityException) {
            throw PreludeAuthError.LockUnavailable("Cannot store the biometrics-only marker: ${e.message}")
        }
    }

    override fun clear() {
        file.delete()
    }

    private companion object {
        const val DIRECTORY = "so.prelude.auth.lock"

        fun hash(domain: String): String =
            MessageDigest
                .getInstance("SHA-256")
                .digest(domain.toByteArray())
                .joinToString("") { "%02x".format(it) }
    }
}

/**
 * Returns once [cipher] completed under a strong biometric; throws
 * otherwise. No device-credential fallback.
 */
internal object SystemBiometricPrompter {
    suspend fun authenticate(
        activity: FragmentActivity,
        title: String,
        cipher: Cipher,
    ) {
        val info =
            BiometricPrompt.PromptInfo
                .Builder()
                .setTitle(title)
                .setNegativeButtonText("Cancel")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .build()

        withContext(Dispatchers.Main) {
            suspendCancellableCoroutine { continuation ->
                val prompt =
                    BiometricPrompt(
                        activity,
                        ContextCompat.getMainExecutor(activity),
                        object : BiometricPrompt.AuthenticationCallback() {
                            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                val completed = result.cryptoObject?.cipher
                                val ok = completed != null && runCatching { completed.doFinal(ByteArray(1)) }.isSuccess
                                if (ok) {
                                    continuation.resume(Unit)
                                } else {
                                    continuation.resumeWithException(
                                        PreludeAuthError.LockUnavailable("Biometric check was not confirmed"),
                                    )
                                }
                            }

                            override fun onAuthenticationError(
                                errorCode: Int,
                                errString: CharSequence,
                            ) {
                                continuation.resumeWithException(PreludeAuthError.LockUnavailable(errString.toString()))
                            }
                        },
                    )
                prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
                continuation.invokeOnCancellation { prompt.cancelAuthentication() }
            }
        }
    }
}
