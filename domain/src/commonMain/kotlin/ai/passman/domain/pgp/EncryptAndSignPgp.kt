package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.repository.PgpRepository

class EncryptAndSignPgp(
    private val pgpRepository: PgpRepository
) : Usecase<EncryptAndSignPgp.EncryptAndSignPgpData, Outcome<String>> {

    sealed interface EncryptAndSignPgpData

    /** Encrypt to [recipient] and unlock [signer] with [password]. */
    data class EncryptAndSignPgpText(
        val plainText: String,
        val recipient: PgpKeyRef,
        val signer: PgpKeyRef,
        val password: String,
        val armor: Boolean
    ): EncryptAndSignPgpData

    /** Encrypt to [recipient] and unlock [signer] with [password]. */
    data class EncryptAndSignPgpFile(
        val filePath: String,
        val recipient: PgpKeyRef,
        val signer: PgpKeyRef,
        val password: String,
        val armor: Boolean
    ): EncryptAndSignPgpData

    override suspend fun invoke(param: EncryptAndSignPgpData): Outcome<String> {
        return when (param) {
            is EncryptAndSignPgpText -> pgpRepository.signAndEncrypt(
                plainText = param.plainText,
                recipient = param.recipient,
                signer = param.signer,
                keyPassword = param.password,
            )
            is EncryptAndSignPgpFile -> pgpRepository.signAndEncryptFile(
                plainFilePath = param.filePath,
                recipient = param.recipient,
                signer = param.signer,
                keyPassword = param.password,
            )
        }
    }
}
