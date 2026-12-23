package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.base.model.isSuccessful
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.domain.pgp.repository.PgpRepository

class CreatePublicKeyFile(
    private val pgpRepository: PgpRepository,
    private val pgpEventPersistence: PgpEventPersistence,
) : Usecase<Long, Outcome<Unit>> {
    override suspend fun invoke(param: Long): Outcome<Unit> =
        pgpRepository.createPublicKeyFile(param).also { outcome ->
            if (outcome.isSuccessful()) pgpEventPersistence.update(PgpEvent.KeyModified)
        }
}
