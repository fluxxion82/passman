package ai.passman.domain.keystore

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.model.SignedEncryptedFile
import ai.passman.domain.keystore.repository.KeystoreRepository

class EncryptAndSignFile(
    private val keystoreRepository: KeystoreRepository,
) : Usecase<EncryptAndSignFile.Request, Outcome<SignedEncryptedFile>> {
    data class Request(
        val keystorePath: String,
        val keystoreName: String,
        val keyAlias: String,
        val keyPassword: String,
        val cipherSalt: String,
        val filePath: String,
    ) {
        override fun toString() = "EncryptAndSignFile.Request"
    }

    override suspend fun invoke(param: Request): Outcome<SignedEncryptedFile> =
        keystoreRepository.encryptAndSignFile(param)
}
