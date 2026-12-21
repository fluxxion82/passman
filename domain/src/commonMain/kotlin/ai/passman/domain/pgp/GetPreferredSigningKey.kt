package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.pgp.repository.PgpRepository

class GetPreferredSigningKey(
    private val pgpRepository: PgpRepository,
) : Usecase<Unit, String?> {
    override suspend fun invoke(param: Unit): String? = pgpRepository.getPreferredSigningKeyFingerprint()
}
