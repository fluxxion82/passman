package ai.passman.platform.vault

import ai.passman.crypto.vault.VaultSessionKey

enum class VaultKind { Current, LegacyRsa, NotPortable }

internal class MissingRecoveryRecord(portable: Boolean) : IllegalStateException(
    if (portable) "The recovery record of this vault is missing. Restore the keystore folder from a backup"
    else "Open your password list first",
)

internal class NewerRecoveryRecordRequired : IllegalStateException("This vault needs a newer recovery record")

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
