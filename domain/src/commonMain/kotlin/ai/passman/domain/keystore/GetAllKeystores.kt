package ai.passman.domain.keystore

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.reloading
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.persistence.KeystoreEventPersistence
import ai.passman.domain.keystore.repository.KeystoreRepository
import kotlinx.coroutines.flow.Flow

class GetAllKeystores(
    private val keystoreRepository: KeystoreRepository,
    private val keystoreEventPersistence: KeystoreEventPersistence,
) : Usecase<Unit, Flow<List<KeyStoreInfo>>> {
    override suspend fun invoke(param: Unit): Flow<List<KeyStoreInfo>> =
        keystoreEventPersistence.events().reloading {
            keystoreRepository.getAllKeystores()
        }
}
