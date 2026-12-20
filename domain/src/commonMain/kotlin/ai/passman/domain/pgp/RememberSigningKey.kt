package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.pgp.repository.PgpRepository

class RememberSigningKey(
    private val pgpRepository: PgpRepository,
) : Usecase<Long, Unit> {
    override suspend fun invoke(param: Long) = pgpRepository.setPreferredSigningKeyId(param)
}
