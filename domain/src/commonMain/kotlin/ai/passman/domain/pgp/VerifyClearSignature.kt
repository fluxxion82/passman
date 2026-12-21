package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.domain.pgp.repository.PgpRepository

/** Verifies a clear signature against the chosen certificate only, as decrypt-and-verify reports it. */
class VerifyClearSignature(
    private val pgpRepository: PgpRepository
) : Usecase<VerifyClearSignature.VerifyClearSignPgpData, Outcome<PgpSignatureStatus.Verified>> {

    sealed interface VerifyClearSignPgpData
    data class VerifyClearSignPgpText(val signature: String, val signer: PgpKeyRef): VerifyClearSignPgpData
    data class VerifyClearSignPgpFile(val filePath: String, val signer: PgpKeyRef): VerifyClearSignPgpData

    override suspend fun invoke(param: VerifyClearSignPgpData): Outcome<PgpSignatureStatus.Verified> {
        return when (param) {
            is VerifyClearSignPgpFile -> pgpRepository.verifyClearSignatureFile(param.filePath, param.signer)
            is VerifyClearSignPgpText -> pgpRepository.verifyClearSignature(param.signature, param.signer)
        }
    }
}
