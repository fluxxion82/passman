package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.pgp.repository.PgpRepository

class RememberSigningKey(
    private val pgpRepository: PgpRepository,
) : Usecase<String, Unit> {
    override suspend fun invoke(param: String) = pgpRepository.setPreferredSigningKeyFingerprint(param)
}
