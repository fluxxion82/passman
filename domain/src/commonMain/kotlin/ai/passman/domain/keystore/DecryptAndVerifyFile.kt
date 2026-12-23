package ai.passman.domain.keystore

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.repository.KeystoreRepository

class DecryptAndVerifyFile(
    private val keystoreRepository: KeystoreRepository,
) : Usecase<DecryptAndVerifyFile.Request, Outcome<String>> {
    data class Request(
        val keystorePath: String,
        val keystoreName: String,
        val keyAlias: String,
        val keyPassword: String,
        val cipherSalt: String,
        val filePath: String,
        val signature: String,
    ) {
        override fun toString() = "DecryptAndVerifyFile.Request"
    }

    override suspend fun invoke(param: Request): Outcome<String> =
        keystoreRepository.decryptAndVerifyFile(param)
}
