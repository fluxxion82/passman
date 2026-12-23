package ai.passman.domain.user.persistences

import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.UserEvent
import kotlinx.coroutines.flow.Flow

interface UserEventPersistence {
    /** The last login announcement in this process, or null before the first one. */
    fun announcedUser(): AppUser? = null
    fun events(): Flow<UserEvent>
    suspend fun update(event: UserEvent)
}
