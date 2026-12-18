package so.prelude.android.auth.lock

import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import so.prelude.android.auth.PreludeAuthClient
import so.prelude.android.auth.PreludeAuthError
import so.prelude.android.auth.isSealed
import so.prelude.android.auth.seal
import so.prelude.android.auth.unseal

/**
 * Seals a [PreludeAuthClient] after [thresholdMs] in the background
 * and lifts the seal once presence is proven. Calling [seal] on the
 * client directly bypasses [isLocked].
 *
 * [lockOnStart] seals in [start] so relaunching is not a way past
 * the lock; pass `false` when rebuilding mid-session.
 */
class PreludeIdleLock(
    private val client: PreludeAuthClient,
    thresholdMs: Long,
    private val unlockTitle: String = "Unlock to continue",
    private val lockOnStart: Boolean = true,
    maxAttempts: Int = AppLockStore.DEFAULT_MAX_ATTEMPTS,
) {
    private val store =
        AppLockStore(
            context = client.applicationContext ?: error("PreludeIdleLock needs a client built with a Context"),
            domain = client.domain,
            maxAttempts = maxAttempts,
        )
    private val policy = IdleLockPolicy(thresholdMs)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val _isLocked = MutableStateFlow(false)
    private val initial = store.flags()
    private val _isEnabled = MutableStateFlow(initial.isEnabled)
    private val _isBiometricsEnabled = MutableStateFlow(initial.isBiometricsEnabled)
    private val _isBiometricsOnly = MutableStateFlow(initial.isBiometricsOnly)

    val isLocked: StateFlow<Boolean> = _isLocked.asStateFlow()

    /**
     * Whether the lock is armed: a passcode is set, or biometrics
     * alone ([enableBiometrics] with `withoutPasscode`). Show set-up
     * while `false`.
     */
    val isEnabled: StateFlow<Boolean> = _isEnabled.asStateFlow()

    val isBiometricsEnabled: StateFlow<Boolean> = _isBiometricsEnabled.asStateFlow()

    /**
     * Biometrics are the only way in; show no passcode field. Stays
     * `true` when a new fingerprint invalidates the key: the lock
     * stays on and [unlockWithBiometrics] throws `LockedOut`.
     */
    val isBiometricsOnly: StateFlow<Boolean> = _isBiometricsOnly.asStateFlow()

    val isBiometricsAvailable: Boolean
        get() = store.isBiometricsAvailable

    // MARK: - Enrollment

    /**
     * Also drops the biometric shortcut, armed against the old one,
     * and leaves biometrics-only mode. Throws `SessionLocked` while
     * locked: a new credential set then would be a way past the lock.
     */
    suspend fun setPasscode(passcode: String) {
        requireUnlocked()
        mutate { setPasscode(passcode) }
    }

    /**
     * Arms biometrics. Without a passcode this throws, so there is
     * always a way in, unless [withoutPasscode] is `true`: biometrics
     * then become the only way in. A new fingerprint then makes
     * [unlockWithBiometrics] throw `LockedOut`, and the user must sign
     * in again. With a passcode set, [withoutPasscode] changes
     * nothing. Throws `SessionLocked` while locked.
     */
    suspend fun enableBiometrics(withoutPasscode: Boolean = false) {
        requireUnlocked()
        mutate { enableBiometrics(withoutPasscode) }
    }

    /**
     * In biometrics-only mode this turns the lock off. Throws
     * `SessionLocked` while locked.
     */
    suspend fun disableBiometrics() {
        requireUnlocked()
        mutate { disableBiometrics() }
    }

    /**
     * Call on sign-out, after the session is gone: this forgets every
     * credential but does not lift a seal.
     */
    suspend fun disable() {
        mutate { clear() }
        _isLocked.value = false
    }

    private fun requireUnlocked() {
        if (_isLocked.value || client.isSealed) {
            throw PreludeAuthError.SessionLocked("Unlock the session before changing the lock")
        }
    }

    /** Runs [change] on IO, then publishes what the store holds, even after a throw. */
    private suspend fun mutate(change: AppLockStore.() -> Unit) {
        try {
            withContext(Dispatchers.IO) { store.change() }
        } finally {
            publish(withContext(Dispatchers.IO) { store.flags() })
        }
    }

    private fun publish(flags: LockFlags) {
        _isEnabled.value = flags.isEnabled
        _isBiometricsEnabled.value = flags.isBiometricsEnabled
        _isBiometricsOnly.value = flags.isBiometricsOnly
    }

    // MARK: - Observing

    /** Start observing. Idempotent. */
    fun start() {
        scope.launch {
            if (observing) return@launch
            ProcessLifecycleOwner.get().lifecycle.addObserver(observer)
            observing = true
            if (lockOnStart) sealPublishingFirst()
        }
    }

    fun stop() {
        scope.launch {
            ProcessLifecycleOwner.get().lifecycle.removeObserver(observer)
            observing = false
        }
    }

    // MARK: - Locking

    /** Does nothing when signed out or with the lock off; there would be no way back in. */
    suspend fun lock() {
        if (!_isEnabled.value) return
        _isLocked.value = client.seal()
    }

    /** Throws `InvalidPasscode` while attempts remain and `LockedOut` once they are spent. */
    suspend fun unlock(passcode: String) {
        withContext(Dispatchers.IO) { store.verify(passcode) }
        lift()
    }

    /**
     * Throws `LockUnavailable` when no shortcut is armed, or on a
     * cancel or a biometric lockout; the user can retry. In
     * biometrics-only mode, throws `LockedOut` when the key is gone
     * or invalidated by a new fingerprint: sign the user out.
     */
    suspend fun unlockWithBiometrics(activity: FragmentActivity) {
        store.verifyBiometrics(activity, unlockTitle)
        lift()
    }

    /** Drop the lock without authenticating; for use after sign-out. */
    fun clear() {
        _isLocked.value = false
    }

    private suspend fun lift() {
        // A seal still running would evict the token after the unseal.
        sealJob?.join()
        client.unseal()
        _isLocked.value = false
    }

    // MARK: - Lifecycle

    /** Touched on the main thread only, via [scope]. */
    private var observing = false

    @Volatile
    private var sealJob: Job? = null

    // ProcessLifecycleOwner already debounces activity-to-activity
    // transitions and knows the state at subscription time.
    private val observer =
        object : DefaultLifecycleObserver {
            override fun onStart(owner: LifecycleOwner) = sealIfIdle()

            override fun onStop(owner: LifecycleOwner) = policy.markBackgrounded()
        }

    private fun sealIfIdle() {
        if (policy.shouldSealOnForeground()) sealPublishingFirst()
    }

    /** Published before the app draws; withdrawn if there was no session to seal. */
    private fun sealPublishingFirst() {
        if (!_isEnabled.value) return
        _isLocked.value = true
        sealJob =
            scope.launch {
                if (!client.seal()) _isLocked.value = false
            }
    }
}
