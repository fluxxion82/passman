package ai.passman.domain.keystore

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.reloading
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.keystore.persistence.KeystoreEventPersistence
import ai.passman.domain.keystore.repository.KeystoreRepository
import kotlinx.coroutines.flow.Flow

class GetKeystore(
    private val keystoreRepository: KeystoreRepository,
    private val keystoreEventPersistence: KeystoreEventPersistence,
) : Usecase<GetKeystore.GetKeystoreRequest, Flow<KeystoreLookup>> {
    data class GetKeystoreRequest(val path: String, val name: String)

    override suspend fun invoke(param: GetKeystoreRequest): Flow<KeystoreLookup> =
        keystoreEventPersistence.events().reloading {
            keystoreRepository.loadKeystore(param.path, param.name)
        }
}
