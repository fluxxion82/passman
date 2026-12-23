package ai.passman.domain.keystore.repository

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.crypto.model.EncryptedData
import ai.passman.domain.keystore.CreateKeyStore
import ai.passman.domain.keystore.DecryptAndVerifyFile
import ai.passman.domain.keystore.EncryptAndSignFile
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.keystore.model.SignedEncryptedFile

interface KeystoreRepository {
    suspend fun createKeyStore(request: CreateKeyStore.CreateRequest): Outcome<KeyStoreInfo>
    suspend fun importKeystoreFile(filepath: String): Outcome<Unit>
    /**
     * Three-state on purpose: a directory that lists without [name] means the keystore is gone,
     * while a directory that will not list at all says nothing about whether it is.
     */
    suspend fun loadKeystore(path: String, name: String): KeystoreLookup
    suspend fun getAllKeystores(): List<KeyStoreInfo>
    suspend fun getAliases(path: String, keystoreName: String, password: String): Outcome<List<KeystoreKey>>
    /** Returns the loaded key, even when it supports no actions, or null if the path, name or alias is missing. */
    suspend fun getKeystoreKey(keystorePath: String, keystoreName: String, alias: String): KeystoreKey?
    suspend fun updateKeystore(
        keystorePath: String,
        keystoreName: String,
        keystorePassword: String,
        newKeyAlias: String?,
        newKeyPassword: String?,
        newKeyAlgo: KeystoreKeyAlgorithm?,
    ): Outcome<Unit>
    suspend fun deleteKeystore(path: String, name: String, password: String): Boolean
    suspend fun deleteKeystoreKey(path: String, name: String, password: String, keyAlias: String): Boolean

    suspend fun encryptText(
        keystorePath: String, keystoreName: String, keyAlias: String, keyPassword: String, cipherSalt: String, plainData: String
    ): Outcome<EncryptedData>
    suspend fun encryptFile(
        keystorePath: String, keystoreName: String, keyAlias: String, keyPassword: String, cipherSalt: String, filePath: String
    ): Outcome<EncryptedData>

    suspend fun decryptText(
        keystorePath: String,
        keystoreName: String,
        keyAlias: String,
        keyPassword: String,
        cipherSalt: String,
        cipherData: String,
    ): Outcome<String>
    suspend fun decryptFile(
        keystorePath: String,
        keystoreName: String,
        keyAlias: String,
        keyPassword: String,
        cipherSalt: String,
        filePath: String,
    ): Outcome<String>

    suspend fun signText(keystorePath: String, keystoreName: String, keyAlias: String, data: String, password: String): Outcome<String>
    suspend fun signFile(filePath: String, keystorePath: String, keystoreName: String, keyAlias: String, password: String): Outcome<String>
    suspend fun verifySignature(keystorePath: String, keystoreName: String, keyAlias: String, data: String, signature: String): Outcome<Boolean>
    suspend fun verifySignatureFile(keystorePath: String, keystoreName: String, keyAlias: String, dataPath: String, signature: String): Outcome<Boolean>
    suspend fun encryptAndSignFile(request: EncryptAndSignFile.Request): Outcome<SignedEncryptedFile>
    suspend fun decryptAndVerifyFile(request: DecryptAndVerifyFile.Request): Outcome<String>
    suspend fun getPublicKeyBytes(): ByteArray

    /**
     * Bilateral Sync Mode push/pull, against the [TrustedDevice] record the user chose — see
     * [ai.passman.domain.password.repository.PasswordRepository.pushPasswordDatabase] for why the
     * record travels rather than its address.
     */
    suspend fun transferKeystores(device: TrustedDevice): Outcome<Unit>
    suspend fun pushKeystores(device: TrustedDevice): Outcome<Unit>
    suspend fun pullKeystores(device: TrustedDevice): Outcome<Unit>

    fun clearKeyStore()
}
