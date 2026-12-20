package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.repository.PgpRepository

/** Exports a standalone public ring for sharing. The original file can contain other keys. */
class GetPgpPublicKeyPath(
    private val pgpRepository: PgpRepository,
) : Usecase<Long, Outcome<String>> {
    override suspend fun invoke(param: Long): Outcome<String> {
        return pgpRepository.exportPublicKey(keyId = param)
    }
}
