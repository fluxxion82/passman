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
    copy: VaultCopy? = null,
    prepare: () -> Unit,
    sealAndVerify: () -> ByteArray,
    open: (ByteArray) -> ByteArray,
    onReadError: ((String) -> Unit)? = null,
): Boolean = withExclusiveLock {
    prepare()
    val retained = copy?.let { retainPreMigration(username, original, it) }
    val sealed = sealAndVerify()
    if (!replaceIfUnchanged(username, original, sealed, rotateBackup = false)) return@withExclusiveLock false

    var observed = sealed
    val verified = runCatching {
        observed = read(username)
        check(observed.contentEquals(sealed))
        val opened = open(observed)
        try {
            opened.contentEquals(plaintext)
        } finally {
            opened.fill(0)
        }
    }.onFailure { if (it is CancellationException) throw it }.getOrDefault(false)
    if (verified) return@withExclusiveLock true

    val restored = (1..ROLLBACK_ATTEMPTS).any {
        runCatching {
            replaceIfUnchanged(username, observed, original, rotateBackup = false)
        }.onFailure { if (it is CancellationException) throw it }.getOrDefault(false)
    }
    if (!restored) {
        val recovered = runCatching {
            val current = read(username)
            check(!current.contentEquals(observed))
            open(current).fill(0)
        }.onFailure { if (it is CancellationException) throw it }.isSuccess
        if (!recovered) {
            val message = if (retained != null) {
                "Could not restore the vault. Recover from $retained"
            } else {
                "Could not restore the vault. Restore it from a backup"
            }
            KLogger.e { message }
            onReadError?.invoke(message)
        }
    }
    false
} ?: false
