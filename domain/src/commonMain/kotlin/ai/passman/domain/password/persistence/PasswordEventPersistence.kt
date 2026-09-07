package ai.passman.domain.password.persistence

import ai.passman.domain.password.model.PasswordEvent
import kotlinx.coroutines.flow.SharedFlow

interface PasswordEventPersistence {
    fun events(): SharedFlow<PasswordEvent>
    suspend fun update(event: PasswordEvent)
}
