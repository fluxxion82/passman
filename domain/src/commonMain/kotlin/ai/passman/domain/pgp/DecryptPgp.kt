package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.repository.PgpRepository

class DecryptPgp(
    private val pgpRepository: PgpRepository
) : Usecase<DecryptPgp.DecryptPgpData, Outcome<PgpDecryption>> {

    sealed class DecryptPgpData {
        data class DecryptPgpText(val encryptedText: String, val recipient: PgpKeyRef, val password: String): DecryptPgpData()
        data class DecryptPgpFile(val encryptedFilePath: String, val recipient: PgpKeyRef, val password: String): DecryptPgpData()
    }

    override suspend fun invoke(param: DecryptPgpData): Outcome<PgpDecryption> {
        return when (param) {
            is DecryptPgpData.DecryptPgpFile -> pgpRepository.decryptPgpFile(param.encryptedFilePath, param.recipient, param.password)
            is DecryptPgpData.DecryptPgpText -> pgpRepository.decryptPgpMessage(param.encryptedText, param.recipient, param.password)
        }
    }
}
