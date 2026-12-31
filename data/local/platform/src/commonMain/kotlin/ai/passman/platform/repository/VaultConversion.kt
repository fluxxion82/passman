package ai.passman.platform.repository

import ai.passman.logging.KLogger
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.storage.VaultCopy
import kotlinx.coroutines.CancellationException

private const val ROLLBACK_ATTEMPTS = 3

/** A wrapping change carries no edits, so even a failed read-back can be undone safely. */
internal fun PasswordDatabaseStorage.convertVault(
    username: String,
    original: ByteArray,
    plaintext: ByteArray,
    copy: VaultCopy,
    prepare: () -> Unit,
    sealAndVerify: () -> ByteArray,
    open: (ByteArray) -> ByteArray,
    onReadError: ((String) -> Unit)? = null,
): Boolean = withExclusiveLock {
    prepare()
    val retained = retainPreMigration(username, original, copy)
    val sealed = sealAndVerify()
    if (!replaceIfUnchanged(username, original, sealed, rotateBackup = false)) return@withExclusiveLock false

    val verified = runCatching {
        val bytes = read(username)
        check(bytes.contentEquals(sealed))
        val opened = open(bytes)
        try {
            opened.contentEquals(plaintext)
        } finally {
            opened.fill(0)
        }
    }.onFailure { if (it is CancellationException) throw it }.getOrDefault(false)
    if (verified) return@withExclusiveLock true

    val restored = runCatching {
        repeat(ROLLBACK_ATTEMPTS) {
            if (replaceIfUnchanged(username, sealed, original, rotateBackup = false)) return@runCatching true
        }
        false
    }.onFailure { if (it is CancellationException) throw it }.getOrDefault(false)
    if (!restored) {
        val recovered = runCatching {
            val current = read(username)
            check(!current.contentEquals(sealed))
            open(current).fill(0)
        }.onFailure { if (it is CancellationException) throw it }.isSuccess
        if (!recovered) {
            val message = "Could not restore the vault. Recover from $retained"
            KLogger.e { message }
            onReadError?.invoke(message)
        }
    }
    false
} ?: false
