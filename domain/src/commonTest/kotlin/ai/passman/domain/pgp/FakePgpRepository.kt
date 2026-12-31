package ai.passman.domain.pgp

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.model.PgpPrivateKeyExport
import ai.passman.domain.pgp.model.PgpVerifiedText
import ai.passman.domain.pgp.model.SubKeyAction
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.pgp.model.UserIdAction
import ai.passman.domain.pgp.repository.PgpRepository

/**
 * Hand-written stand-in for [PgpRepository].
 *
 * These tests live in commonTest and therefore compile for iOS and JS as well as the JVM,
 * so a JVM-only mocking framework is not an option — the original versions of these tests
 * were written against mockk and could never have run here.
 *
 * Only the methods the use-cases under test actually call are given behaviour. Everything
 * else fails loudly rather than silently returning a default, so a test that strays outside
 * what it set up gets an obvious error instead of a confusing assertion failure.
 */
class FakePgpRepository(
    private val encrypt: (plainText: String) -> Outcome<String> = { unsupported("encryptPgpMessage") },
    private val encryptFile: (filePath: String) -> Outcome<String> = { unsupported("encryptPgpFile") },
    private val decrypt: (encryptedText: String) -> Outcome<PgpDecryption> = { unsupported("decryptPgpMessage") },
    private val decryptFile: (path: String) -> Outcome<PgpDecryption> = { unsupported("decryptPgpFile") },
    private val verify: (encryptedText: String) -> Outcome<PgpDecryption> = { unsupported("verifyAndDecrypt") },
    private val verifyFile: (path: String) -> Outcome<PgpDecryption> = { unsupported("verifyAndDecryptFile") },
    private val importDeveloperKey: (force: Boolean) -> Outcome<Boolean> = { unsupported("importBundledDeveloperKey") },
    private val keys: suspend () -> List<PgpKeyPair> = { unsupported("getKeys") },
    private val keyCreate: (name: String) -> Outcome<String> = { unsupported("createPgpKey") },
    private val publicKeyFileCreate: (Long) -> Outcome<Unit> = { unsupported("createPublicKeyFile") },
    private val keyImport: (path: String) -> Outcome<Unit> = { unsupported("importPgpFile") },
    private val passwordChange: (oldPassword: String) -> Outcome<Unit> = { unsupported("changeKeyPassword") },
    private val subKeyAdd: (algorithm: PgpKeyAlgorithm) -> Outcome<Unit> = { unsupported("addSubKey") },
    private val subKeyModify: (action: SubKeyAction) -> Outcome<Unit> = { unsupported("modifySubKey") },
    private val userIdModify: (action: UserIdAction) -> Outcome<Unit> = { unsupported("modifyUserId") },
    private val push: suspend (TrustedDevice) -> Outcome<Unit> = { unsupported("pushPgpKeys") },
    private val pull: suspend (TrustedDevice) -> Outcome<Unit> = { unsupported("pullPgpKeys") },
    private val getPreferredSigningKey: () -> String? = { unsupported("getPreferredSigningKeyFingerprint") },
    private val setPreferredSigningKey: (String) -> Unit = { unsupported("setPreferredSigningKeyFingerprint") },
) : PgpRepository {

    val encryptCalls = mutableListOf<Pair<String, PgpKeyRef>>()
    val decryptCalls = mutableListOf<Triple<String, PgpKeyRef, String>>()
    val verifyCalls = mutableListOf<Triple<String, PgpKeyRef, String>>()
    val importDeveloperKeyCalls = mutableListOf<Boolean>()
    val keyCreateCalls = mutableListOf<String>()
    val keyImportCalls = mutableListOf<String>()
    val passwordChangeCalls = mutableListOf<Pair<String, String>>()
    val subKeyAddCalls = mutableListOf<PgpKeyAlgorithm>()
    val subKeyModifyCalls = mutableListOf<Pair<String, SubKeyAction>>()
    val userIdModifyCalls = mutableListOf<Pair<UserId, UserIdAction>>()

    override suspend fun encryptPgpMessage(plainText: String, recipient: PgpKeyRef): Outcome<String> {
        encryptCalls += plainText to recipient
        return encrypt(plainText)
    }

    override suspend fun encryptPgpFile(filePath: String, recipient: PgpKeyRef): Outcome<String> {
        encryptCalls += filePath to recipient
        return encryptFile(filePath)
    }

    override suspend fun decryptPgpMessage(
        encryptedText: String,
        recipient: PgpKeyRef,
        keyPassword: String,
    ): Outcome<PgpDecryption> {
        decryptCalls += Triple(encryptedText, recipient, keyPassword)
        return decrypt(encryptedText)
    }

    override suspend fun decryptPgpFile(
        encryptedFilePath: String,
        recipient: PgpKeyRef,
        keyPassword: String,
    ): Outcome<PgpDecryption> {
        decryptCalls += Triple(encryptedFilePath, recipient, keyPassword)
        return decryptFile(encryptedFilePath)
    }

    override suspend fun getKeys(): List<PgpKeyPair> = keys()
    override suspend fun getKey(keyId: Long): PgpKeyPair? = unsupported("getKey")
    override suspend fun getPreferredSigningKeyFingerprint(): String? = getPreferredSigningKey()
    override suspend fun setPreferredSigningKeyFingerprint(fingerprint: String) = setPreferredSigningKey(fingerprint)
    override suspend fun exportPublicKey(keyId: Long): Outcome<String> = unsupported("exportPublicKey")
    override suspend fun createPublicKeyFile(keyId: Long): Outcome<Unit> = publicKeyFileCreate(keyId)
    override suspend fun getSecretKeyPath(keyId: Long, passphrase: String): Outcome<PgpPrivateKeyExport> =
        unsupported("getSecretKeyPath")
    override fun discardPrivateKeyExport(path: String): Unit = unsupported("discardPrivateKeyExport")
    override suspend fun createPgpKey(
        name: String,
        email: String,
        password: String,
        algorithm: PgpKeyAlgorithm,
        length: Int,
        expiration: Long,
    ): Outcome<String> {
        keyCreateCalls += name
        return keyCreate(name)
    }

    override suspend fun clearSign(plainText: String, signer: PgpKeyRef, keyPassword: String): Outcome<String> =
        unsupported("clearSign")

    override suspend fun clearSignFile(
        plainFilePath: String,
        signer: PgpKeyRef,
        keyPassword: String,
    ): Outcome<String> = unsupported("clearSignFile")

    override suspend fun sign(
        plainText: String,
        signer: PgpKeyRef,
        passPhrase: String,
        armor: Boolean,
        digestName: String,
    ): Outcome<String> = unsupported("sign")

    override suspend fun verifyClearSignature(signedText: String, signer: PgpKeyRef): Outcome<PgpVerifiedText> =
        unsupported("verifyClearSignature")

    override suspend fun verifyClearSignatureFile(signedFilePath: String, signer: PgpKeyRef): Outcome<PgpVerifiedText> =
        unsupported("verifyClearSignatureFile")

    override suspend fun verifySignature(signatureText: String, publicKeyPath: String): Outcome<Unit> =
        unsupported("verifySignature")

    override suspend fun signAndEncrypt(
        plainText: String,
        recipient: PgpKeyRef,
        signer: PgpKeyRef,
        keyPassword: String,
    ): Outcome<String> = unsupported("signAndEncrypt")

    override suspend fun signAndEncryptFile(
        plainFilePath: String,
        recipient: PgpKeyRef,
        signer: PgpKeyRef,
        keyPassword: String,
    ): Outcome<String> = unsupported("signAndEncryptFile")

    override suspend fun verifyAndDecrypt(
        encryptedText: String,
        recipient: PgpKeyRef,
        keyPassword: String,
    ): Outcome<PgpDecryption> {
        verifyCalls += Triple(encryptedText, recipient, keyPassword)
        return verify(encryptedText)
    }

    override suspend fun verifyAndDecryptFile(
        encryptedFilePath: String,
        recipient: PgpKeyRef,
        keyPassword: String,
    ): Outcome<PgpDecryption> {
        verifyCalls += Triple(encryptedFilePath, recipient, keyPassword)
        return verifyFile(encryptedFilePath)
    }

    override suspend fun modifyUserId(
        keyPair: PgpKeyPair,
        password: String,
        userId: UserId,
        userIdAction: UserIdAction,
    ): Outcome<Unit> {
        userIdModifyCalls += userId to userIdAction
        return userIdModify(userIdAction)
    }

    override suspend fun addSubKey(
        keyPair: PgpKeyPair,
        password: String,
        algorithm: PgpKeyAlgorithm,
        length: Int,
        expiration: Long,
    ): Outcome<Unit> {
        subKeyAddCalls += algorithm
        return subKeyAdd(algorithm)
    }

    override suspend fun modifySubKey(
        keyPair: PgpKeyPair,
        password: String,
        subKeyId: String,
        action: SubKeyAction,
    ): Outcome<Unit> {
        subKeyModifyCalls += subKeyId to action
        return subKeyModify(action)
    }

    override suspend fun changeKeyExpiry(keyPair: PgpKeyPair, password: String, newExpiry: Long) =
        unsupported("changeKeyExpiry")

    override suspend fun changeSubKeyExpiry(keyPair: PgpKeyPair, password: String, newExpiry: Long) =
        unsupported("changeSubKeyExpiry")

    override suspend fun changeKeyPassword(
        keyPair: PgpKeyPair,
        oldPassword: String,
        newPassword: String,
    ): Outcome<Unit> {
        passwordChangeCalls += oldPassword to newPassword
        return passwordChange(oldPassword)
    }

    override suspend fun importPgpFile(path: String): Outcome<Unit> {
        keyImportCalls += path
        return keyImport(path)
    }
    override suspend fun importBundledDeveloperKey(force: Boolean): Outcome<Boolean> {
        importDeveloperKeyCalls += force
        return importDeveloperKey(force)
    }
    override suspend fun deletePgpKey(keyId: Long): Outcome<Unit> = unsupported("deletePgpKey")

    override suspend fun transferPgpKeys(device: TrustedDevice): Outcome<Unit> = unsupported("transferPgpKeys")
    override suspend fun pushPgpKeys(device: TrustedDevice): Outcome<Unit> = push(device)
    override suspend fun pullPgpKeys(device: TrustedDevice): Outcome<Unit> = pull(device)

    companion object {
        private fun unsupported(name: String): Nothing =
            throw UnsupportedOperationException("FakePgpRepository.$name was not configured for this test")
    }
}
