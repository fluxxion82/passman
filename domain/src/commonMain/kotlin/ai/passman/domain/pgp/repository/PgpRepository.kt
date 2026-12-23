package ai.passman.domain.pgp.repository

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.pgp.model.*

interface PgpRepository {
    suspend fun getKeys(): List<PgpKeyPair>
    suspend fun getKey(keyId: Long): PgpKeyPair?

    /** Device-local preference for the current account. The certificate may no longer be present. */
    suspend fun getPreferredSigningKeyFingerprint(): String?

    /** Remembers the primary [fingerprint] so a replacement with the same key ID cannot inherit the choice. */
    suspend fun setPreferredSigningKeyFingerprint(fingerprint: String)

    /** Returns the path of a freshly written file holding only the public ring for [keyId]. */
    suspend fun exportPublicKey(keyId: Long): Outcome<String>

    /** Creates a missing public ring from the selected secret ring on explicit request. */
    suspend fun createPublicKeyFile(keyId: Long): Outcome<Unit>

    /**
     * Path of the standalone file holding [keyId]'s SECRET key ring, released only after
     * [passphrase] actually unlocked the secret key (a real private-key extraction, not a string
     * comparison). A wrong passphrase fails with `PgpFailure.WrongPassword`; a file that also
     * carries other keys or rings is refused — the whole file is what leaves the app.
     */
    suspend fun getSecretKeyPath(keyId: Long, passphrase: String): Outcome<String>

    /** Returns the allocated file base name on success. */
    suspend fun createPgpKey(
        name: String,
        email: String,
        password: String,
        algorithm: PgpKeyAlgorithm,
        length: Int,
        expiration: Long,
    ): Outcome<String>
    suspend fun encryptPgpMessage(plainText: String, recipient: PgpKeyRef): Outcome<String>
    suspend fun encryptPgpFile(filePath: String, recipient: PgpKeyRef): Outcome<String>
    suspend fun decryptPgpMessage(encryptedText: String, recipient: PgpKeyRef, keyPassword: String): Outcome<PgpDecryption>
    suspend fun decryptPgpFile(encryptedFilePath: String, recipient: PgpKeyRef, keyPassword: String): Outcome<PgpDecryption>
    suspend fun clearSign(plainText: String, signer: PgpKeyRef, keyPassword: String): Outcome<String>
    suspend fun clearSignFile(plainFilePath: String, signer: PgpKeyRef, keyPassword: String): Outcome<String>
    suspend fun sign(plainText: String, signer: PgpKeyRef, passPhrase: String, armor: Boolean, digestName: String): Outcome<String>

    /** Verifies a clear-signed text against the chosen certificate [signer], and no other. */
    suspend fun verifyClearSignature(signedText: String, signer: PgpKeyRef): Outcome<PgpVerifiedText>
    suspend fun verifyClearSignatureFile(signedFilePath: String, signer: PgpKeyRef): Outcome<PgpVerifiedText>
    suspend fun verifySignature(signatureText: String, publicKeyPath: String): Outcome<Unit>
    suspend fun signAndEncrypt(plainText: String, recipient: PgpKeyRef, signer: PgpKeyRef, keyPassword: String): Outcome<String>
    suspend fun signAndEncryptFile(plainFilePath: String, recipient: PgpKeyRef, signer: PgpKeyRef, keyPassword: String): Outcome<String>
    suspend fun verifyAndDecrypt(encryptedText: String, recipient: PgpKeyRef, keyPassword: String): Outcome<PgpDecryption>
    suspend fun verifyAndDecryptFile(encryptedFilePath: String, recipient: PgpKeyRef, keyPassword: String): Outcome<PgpDecryption>

    suspend fun modifyUserId(keyPair: PgpKeyPair, password: String, userId: UserId, userIdAction: UserIdAction): Outcome<Unit>

    suspend fun addSubKey(
        keyPair: PgpKeyPair,
        password: String,
        algorithm: PgpKeyAlgorithm,
        length: Int,
        expiration: Long,
    ): Outcome<Unit>
    suspend fun modifySubKey(
        keyPair: PgpKeyPair,
        password: String,
        subKeyId: String,
        action: SubKeyAction,
    ): Outcome<Unit>

    suspend fun changeKeyExpiry(keyPair: PgpKeyPair, password: String, newExpiry: Long)
    suspend fun changeSubKeyExpiry(keyPair: PgpKeyPair, password: String, newExpiry: Long)
    suspend fun changeKeyPassword(keyPair: PgpKeyPair, oldPassword: String, newPassword: String): Outcome<Unit>
    suspend fun importPgpFile(path: String): Outcome<Unit>

    /**
     * Installs the developer public key bundled with the app into the account's key directory,
     * after verifying the bundled armor still parses to exactly the pinned developer fingerprint
     * (a mismatch is refused and nothing is written or recorded). A file already at the
     * destination is only ever replaced when it itself holds the developer key; any other
     * occupant (e.g. placed there by sync) is refused, never overwritten.
     *
     * Success value: `true` when the key was (re)imported, `false` for the already-imported
     * skip. [force] is the explicit menu action: it re-imports even when the once-per-account
     * flag is set (still verified, still occupant-guarded).
     *
     * Scope of "deletion is final": PER DEVICE. The flag is device-local while the key file
     * syncs between paired devices — delete the key on device A, log in on device B, and B's
     * auto-import re-installs it and sync can carry it back to A. Deliberate: no tombstone
     * machinery for a public convenience key.
     */
    suspend fun importBundledDeveloperKey(force: Boolean): Outcome<Boolean>

    suspend fun deletePgpKey(keyId: Long): Outcome<Unit>

    /**
     * Bilateral Sync Mode push/pull, against the [TrustedDevice] record the user chose — see
     * [ai.passman.domain.password.repository.PasswordRepository.pushPasswordDatabase] for why the
     * record travels rather than its address.
     */
    suspend fun transferPgpKeys(device: TrustedDevice): Outcome<Unit>
    suspend fun pushPgpKeys(device: TrustedDevice): Outcome<Unit>
    suspend fun pullPgpKeys(device: TrustedDevice): Outcome<Unit>
}
