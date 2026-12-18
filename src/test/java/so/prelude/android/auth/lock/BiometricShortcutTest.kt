package so.prelude.android.auth.lock

import android.security.keystore.KeyPermanentlyInvalidatedException
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import so.prelude.android.auth.PreludeAuthError
import java.security.KeyStoreException
import javax.crypto.Cipher

class BiometricShortcutTest {
    private class FakeKeys : BiometricKeys {
        var present = false
        var invalidated = false
        var failCreate = false
        var failDelete = false
        val events = mutableListOf<String>()

        override fun exists() = present

        override fun create() {
            if (failCreate) throw PreludeAuthError.LockUnavailable("Cannot create a lock key")
            events += "key+"
            present = true
            invalidated = false
        }

        override fun delete() {
            if (failDelete) throw KeyStoreException("delete failed")
            events += "key-"
            present = false
        }

        override fun cipher(): Cipher? {
            if (!present) return null
            if (invalidated) throw KeyPermanentlyInvalidatedException()
            // The fake prompter never uses it.
            return Cipher.getInstance("AES/GCM/NoPadding")
        }
    }

    private class FakeMarker(
        private val events: MutableList<String>,
    ) : LockMarker {
        var present = false

        override fun isSet() = present

        override fun set() {
            events += "marker+"
            present = true
        }

        override fun clear() {
            events += "marker-"
            present = false
        }
    }

    private class FakePrompter {
        var outcome: PreludeAuthError? = null
        var calls = 0

        suspend fun authenticate(cipher: Cipher) {
            calls++
            outcome?.let { throw it }
        }
    }

    /**
     * The real [BiometricShortcut] and [LockFlags] over fakes; only the
     * passcode storage is faked, as `AppLockStore` hands it in.
     */
    private class Store {
        val keys = FakeKeys()
        val marker = FakeMarker(keys.events)
        val prompter = FakePrompter()
        var available = true
        var hasPasscode = false
        val shortcut = BiometricShortcut(keys, marker, { available }, { hasPasscode })

        private fun flags() = LockFlags(hasPasscode, shortcut.hasMarker, shortcut.isEnabled)

        val isEnabled get() = flags().isEnabled
        val isBiometricsOnly get() = flags().isBiometricsOnly

        fun enableBiometrics(withoutPasscode: Boolean = false) = shortcut.enable(withoutPasscode)

        fun setPasscode(fail: Boolean = false) =
            shortcut.replaceWithPasscode {
                if (fail) throw PreludeAuthError.LockUnavailable("Cannot store the passcode")
                hasPasscode = true
            }

        suspend fun verify() = shortcut.verify(prompter::authenticate)

        fun clear() = shortcut.wipe { hasPasscode = false }
    }

    private fun armed() = Store().apply { enableBiometrics(withoutPasscode = true) }

    // MARK: - Opt-in

    @Test
    fun enableBiometrics_withoutPasscode_byDefault_isStillRefused() {
        val store = Store()
        assertThrows(PreludeAuthError.LockUnavailable::class.java) { store.enableBiometrics() }
        assertFalse(store.isEnabled)
        assertFalse(store.marker.present)
        assertFalse(store.keys.present)
    }

    @Test
    fun enableBiometrics_withoutPasscode_armsTheLock_markerFirst() {
        val store = armed()
        assertTrue(store.isEnabled)
        assertTrue(store.isBiometricsOnly)
        assertTrue(store.shortcut.isEnabled)
        assertEquals(listOf("marker+", "key-", "key+"), store.keys.events)
    }

    @Test
    fun enableBiometrics_withoutPasscode_noEnrollment_armsNothing() {
        val store = Store().apply { available = false }
        assertThrows(PreludeAuthError.LockUnavailable::class.java) { store.enableBiometrics(withoutPasscode = true) }
        assertFalse(store.isEnabled)
    }

    @Test
    fun enableBiometrics_keyCreationFails_withdrawsItsOwnMarker() {
        val store = Store().apply { keys.failCreate = true }
        assertThrows(PreludeAuthError.LockUnavailable::class.java) { store.enableBiometrics(withoutPasscode = true) }
        assertFalse(store.isEnabled)
    }

    @Test
    fun reArm_keyCreationFails_keepsTheLockOn() =
        runTest {
            val store = armed()
            store.keys.failCreate = true
            assertThrows(PreludeAuthError.LockUnavailable::class.java) { store.enableBiometrics(withoutPasscode = true) }
            assertTrue(store.isEnabled)
            assertLockedOut { store.verify() }
        }

    @Test
    fun enableBiometrics_withoutPasscode_withAPasscode_isTheShortcut() {
        val store = Store().apply { hasPasscode = true }
        store.enableBiometrics(withoutPasscode = true)
        assertFalse(store.marker.present)
        assertFalse(store.isBiometricsOnly)
    }

    // MARK: - Fail closed

    @Test
    fun keyGone_lockStaysOn_andUnlockIsLockedOut() =
        runTest {
            val store = armed()
            store.keys.present = false

            assertTrue(store.isEnabled)
            assertLockedOut { store.verify() }
            assertTrue(store.marker.present)
            assertEquals(0, store.prompter.calls)
        }

    @Test
    fun keyInvalidated_isLockedOut_andKeepsTheMarker() =
        runTest {
            val store = armed()
            store.keys.invalidated = true

            assertLockedOut { store.verify() }

            assertTrue(store.marker.present)
            assertTrue(store.isEnabled)
            assertFalse(store.keys.present)
            // Still locked out on the next try, with the key now gone.
            assertLockedOut { store.verify() }
        }

    @Test
    fun keyMissingFromKeystore_isLockedOut() =
        runTest {
            val store = armed()
            // `exists` says yes but `getKey` finds nothing.
            val keys =
                object : BiometricKeys by store.keys {
                    override fun exists() = true

                    override fun cipher(): Cipher? = null
                }
            val shortcut = BiometricShortcut(keys, store.marker, { true }, { false })
            assertLockedOut { shortcut.verify(store.prompter::authenticate) }
        }

    // MARK: - Retryable

    @Test
    fun cancelOrLockout_isRetryable_andClearsNothing() =
        runTest {
            val store = armed()
            store.prompter.outcome = PreludeAuthError.LockUnavailable("Cancel")

            assertUnavailable { store.verify() }

            assertTrue(store.marker.present)
            assertTrue(store.keys.present)
            store.prompter.outcome = null
            store.verify()
        }

    // MARK: - Transitions

    @Test
    fun biometricsOnly_thenSetPasscode_becomesPasscodeMode_markerLast() {
        val store = armed()
        store.keys.events.clear()

        store.setPasscode()

        assertTrue(store.isEnabled)
        assertFalse(store.isBiometricsOnly)
        assertFalse(store.keys.present)
        assertFalse(store.marker.present)
        assertEquals(listOf("key-", "marker-"), store.keys.events)
    }

    @Test
    fun setPasscode_thatFails_keepsTheLockOn() {
        val store = armed()
        assertThrows(PreludeAuthError.LockUnavailable::class.java) { store.setPasscode(fail = true) }
        assertTrue(store.isEnabled)
        assertTrue(store.isBiometricsOnly)
        assertTrue("the key still opens the lock", store.keys.present)
    }

    @Test
    fun enableBiometrics_withoutPasscode_whenTheOldKeyCannotBeDeleted_withdrawsTheMarker() {
        val store = Store()
        store.keys.failDelete = true
        assertThrows(PreludeAuthError.LockUnavailable::class.java) {
            store.enableBiometrics(withoutPasscode = true)
        }
        assertFalse(store.marker.present)
        assertFalse(store.isEnabled)
    }

    @Test
    fun passcodeAndBiometrics_invalidatedKey_isNotALockOut() =
        runTest {
            val store = Store().apply { hasPasscode = true }
            store.enableBiometrics()
            store.keys.invalidated = true

            assertUnavailable { store.verify() }
            assertFalse(store.keys.present)
            assertTrue(store.isEnabled)
        }

    @Test
    fun disableBiometrics_inBiometricsOnlyMode_turnsTheLockOff_keyFirst() {
        val store = armed()
        store.keys.events.clear()

        store.shortcut.disable()

        assertFalse(store.isEnabled)
        assertEquals(listOf("key-", "marker-"), store.keys.events)
    }

    @Test
    fun clear_removesEverything_markerLast() {
        val store = armed()
        store.keys.events.clear()
        store.clear()
        assertEquals(listOf("key-", "marker-"), store.keys.events)
        assertFalse(store.isEnabled)
        assertFalse(store.marker.present)
        assertFalse(store.keys.present)
    }

    private suspend fun assertLockedOut(block: suspend () -> Unit) {
        try {
            block()
        } catch (e: PreludeAuthError.LockedOut) {
            return
        }
        throw AssertionError("expected LockedOut")
    }

    private suspend fun assertUnavailable(block: suspend () -> Unit) {
        try {
            block()
        } catch (e: PreludeAuthError.LockUnavailable) {
            return
        }
        throw AssertionError("expected LockUnavailable")
    }
}
