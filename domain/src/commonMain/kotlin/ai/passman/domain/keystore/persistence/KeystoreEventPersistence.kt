package ai.passman.domain.keystore.persistence

import ai.passman.domain.keystore.model.KeystoreEvent
import kotlinx.coroutines.flow.SharedFlow

interface KeystoreEventPersistence {
    fun events(): SharedFlow<KeystoreEvent>
    suspend fun update(event: KeystoreEvent)
}
