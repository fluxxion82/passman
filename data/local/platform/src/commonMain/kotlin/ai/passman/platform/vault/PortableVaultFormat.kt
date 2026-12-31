package ai.passman.platform.vault

import ai.passman.crypto.vault.VaultSessionKey

enum class VaultKind { Current, LegacyRsa, NotPortable }

private const val MISSING_RECORD = "The recovery record of this vault is missing. " +
    "Your saved recovery phrase or password can still open a copy of the vault file."

internal sealed class RecoveryRecordFailure(
    val userMessage: String,
    diagnostic: String = userMessage,
    cause: Throwable? = null,
) : IllegalStateException(diagnostic, cause)

internal class MissingRecoveryRecord(kind: VaultKind) : RecoveryRecordFailure(
    when (kind) {
        VaultKind.Current -> MISSING_RECORD
        VaultKind.LegacyRsa -> "$MISSING_RECORD For this vault, you also need its P12 file."
        VaultKind.NotPortable -> "Open your password list first"
    },
)

internal class NewerRecoveryRecordRequired : RecoveryRecordFailure("This vault needs a newer recovery record")

internal class UnreadableRecoveryRecord(diagnostic: String, cause: Throwable) : RecoveryRecordFailure(
    "The recovery record cannot be opened on this device. Keep the files and restore them from a backup. " +
        "Your saved recovery phrase or password can still open a copy of the vault file. " +
        "A vault last saved by 1.0.7 or older also needs its P12 file.",
    diagnostic,
    cause,
)

/** Standard, profile-portable primary password-vault representation. */
interface PortableVaultFormat {
    fun seal(username: String, plaintext: ByteArray, sessionKey: VaultSessionKey): ByteArray
    fun open(username: String, ciphertext: ByteArray, sessionKey: VaultSessionKey): ByteArray
    fun kind(ciphertext: ByteArray): VaultKind
    fun prepareSeal(username: String, sessionKey: VaultSessionKey)
    fun onCurrentRead(username: String, sessionKey: VaultSessionKey)
}

internal fun PortableVaultFormat.sealAndVerify(
    username: String,
    plaintext: ByteArray,
    sessionKey: VaultSessionKey,
): ByteArray {
    val sealed = seal(username, plaintext, sessionKey)
    val reopened = open(username, sealed, sessionKey)
    try {
        check(reopened.contentEquals(plaintext)) { "sealed vault content changed" }
        return sealed
    } finally {
        reopened.fill(0)
    }
}
