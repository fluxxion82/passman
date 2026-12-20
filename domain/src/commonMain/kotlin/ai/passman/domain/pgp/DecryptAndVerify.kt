package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.repository.PgpRepository

class DecryptAndVerify(
    private val pgpRepository: PgpRepository
) : Usecase<DecryptAndVerify.DecryptAndVerifyRequest, Outcome<PgpDecryption>> {

    sealed interface DecryptAndVerifyRequest
    data class DecryptAndVerifyText(val encryptedText: String, val recipient: PgpKeyRef, val password: String): DecryptAndVerifyRequest
    data class DecryptAndVerifyFile(val encryptedFilePath: String, val recipient: PgpKeyRef, val password: String): DecryptAndVerifyRequest

    override suspend fun invoke(param: DecryptAndVerifyRequest): Outcome<PgpDecryption> {
        return when (param) {
            is DecryptAndVerifyFile -> pgpRepository.verifyAndDecryptFile(
                encryptedFilePath = param.encryptedFilePath,
                recipient = param.recipient,
                keyPassword = param.password,
            )
            is DecryptAndVerifyText -> pgpRepository.verifyAndDecrypt(
                encryptedText = param.encryptedText,
                recipient = param.recipient,
                keyPassword = param.password,
            )
        }
    }
}
