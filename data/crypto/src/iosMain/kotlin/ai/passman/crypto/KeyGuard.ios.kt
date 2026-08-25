package ai.passman.crypto

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.nativeHeap
import kotlinx.cinterop.ptr
import platform.posix.pthread_mutex_destroy
import platform.posix.pthread_mutex_init
import platform.posix.pthread_mutex_lock
import platform.posix.pthread_mutex_t
import platform.posix.pthread_mutex_unlock

/**
 * iOS: a pthread mutex, because Kotlin/Native has no common `synchronized`.
 *
 * **Currently unexercised.** `PasswordVaultCipher` — the only caller of
 * [ai.passman.crypto.vault.VaultSessionKey.withMaterial] — lives in `jvmAndAndroidMain`, so nothing
 * on iOS takes this lock yet. It is written correctly anyway: an unexercised actual that is wrong is
 * a trap for whoever lands the iOS cipher, and this one guards key material.
 *
 * The mutex is allocated on the native heap and freed by [close] rather than tied to object
 * lifetime, since Kotlin/Native has no finalizer worth relying on. A [KeyGuard] lives exactly as
 * long as the session key it guards, which is a whole login session, so leaking one per session
 * would be a slow leak rather than an immediate one — [close] exists so the key's own teardown can
 * release it deterministically.
 */
@OptIn(ExperimentalForeignApi::class)
internal actual class KeyGuard actual constructor() {
    private val mutex = nativeHeap.alloc<pthread_mutex_t>().also { pthread_mutex_init(it.ptr, null) }

    actual fun <T> withLock(block: () -> T): T {
        pthread_mutex_lock(mutex.ptr)
        try {
            return block()
        } finally {
            pthread_mutex_unlock(mutex.ptr)
        }
    }

    fun close() {
        pthread_mutex_destroy(mutex.ptr)
        nativeHeap.free(mutex.rawPtr)
    }
}
