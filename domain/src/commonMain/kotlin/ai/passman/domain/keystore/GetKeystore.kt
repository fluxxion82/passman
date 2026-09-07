package ai.passman.domain.keystore

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.reloading
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.persistence.KeystoreEventPersistence
import ai.passman.domain.keystore.repository.KeystoreRepository
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.filterNotNull

class GetKeystore(
    private val keystoreRepository: KeystoreRepository,
    private val keystoreEventPersistence: KeystoreEventPersistence,
) : Usecase<GetKeystore.GetKeystoreRequest, Flow<KeyStoreInfo>> {
    data class GetKeystoreRequest(val path: String, val name: String)

    override suspend fun invoke(param: GetKeystoreRequest): Flow<KeyStoreInfo> =
        keystoreEventPersistence.events().reloading {
            keystoreRepository.loadKeystore(param.path, param.name)
        }.filterNotNull()
}
