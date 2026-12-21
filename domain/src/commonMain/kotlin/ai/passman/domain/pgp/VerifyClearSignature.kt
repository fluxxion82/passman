package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.model.PgpVerifiedText
import ai.passman.domain.pgp.repository.PgpRepository

/** Returns the signed text and its signer after verification against the chosen certificate. */
class VerifyClearSignature(
    private val pgpRepository: PgpRepository
) : Usecase<VerifyClearSignature.VerifyClearSignPgpData, Outcome<PgpVerifiedText>> {

    sealed interface VerifyClearSignPgpData
    data class VerifyClearSignPgpText(val signature: String, val signer: PgpKeyRef): VerifyClearSignPgpData {
        override fun toString(): String = "VerifyClearSignPgpText(signature=***, signer=$signer)"
    }
    data class VerifyClearSignPgpFile(val filePath: String, val signer: PgpKeyRef): VerifyClearSignPgpData

    override suspend fun invoke(param: VerifyClearSignPgpData): Outcome<PgpVerifiedText> {
        return when (param) {
            is VerifyClearSignPgpFile -> pgpRepository.verifyClearSignatureFile(param.filePath, param.signer)
            is VerifyClearSignPgpText -> pgpRepository.verifyClearSignature(param.signature, param.signer)
        }
    }
}
