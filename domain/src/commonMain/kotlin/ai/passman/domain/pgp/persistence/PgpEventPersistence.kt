package ai.passman.domain.pgp.persistence

import ai.passman.domain.pgp.model.PgpEvent
import kotlinx.coroutines.flow.SharedFlow

interface PgpEventPersistence {
    fun events(): SharedFlow<PgpEvent>
    suspend fun update(event: PgpEvent)
}
