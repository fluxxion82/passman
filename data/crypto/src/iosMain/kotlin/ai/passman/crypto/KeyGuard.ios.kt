package ai.passman.crypto

import kotlin.concurrent.AtomicInt

/**
 * iOS: a spin lock over an atomic, because Kotlin/Native has no common `synchronized`.
 *
 * **Not a pthread mutex, deliberately.** A `pthread_mutex_t` has to be allocated on the native heap
 * and destroyed by hand, and there is nowhere safe to destroy this one:
 * [ai.passman.crypto.vault.VaultSessionKey] must stay usable after `destroy()` — every later call
 * has to take the lock in order to throw — so the mutex cannot be released when the key is zeroed,
 * and Kotlin/Native has no finalizer worth relying on to release it later. That is a native
 * allocation leaked per login session. An atomic is garbage-collected with its owner and needs no
 * teardown hook at all.
 *
 * Spinning is acceptable *because of how short the critical sections are*: copying 32 bytes plus a
 * boolean check, or setting a flag plus zeroing 32 bytes. Neither can block, allocate or suspend, so
 * a waiter is never parked behind anything slower than a few dozen instructions. This would be the
 * wrong primitive the moment a critical section grew — which is exactly why `block` in
 * [ai.passman.crypto.vault.VaultSessionKey.withMaterial] runs *outside* the lock.
 *
 * **Currently unexercised.** `PasswordVaultCipher` — the only caller — lives in `jvmAndAndroidMain`,
 * so nothing on iOS takes this lock yet. It is written correctly anyway: an unexercised actual that
 * guards key material is not a place to leave a stub for whoever lands the iOS cipher.
 */
internal actual class KeyGuard actual constructor() {
    private val held = AtomicInt(0)

    actual fun <T> withLock(block: () -> T): T {
        while (!held.compareAndSet(0, 1)) {
            // Spin. See the class KDoc for why this is bounded in practice.
        }
        try {
            return block()
        } finally {
            held.value = 0
        }
    }
}
