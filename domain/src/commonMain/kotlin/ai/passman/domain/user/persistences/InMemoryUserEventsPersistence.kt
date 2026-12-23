package ai.passman.domain.user.persistences

import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.UserEvent
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext

class InMemoryUserEventsPersistence(
    private val contextFacade: CoroutinesContextFacade
) : UserEventPersistence {

    private val eventFlow = MutableSharedFlow<UserEvent>(extraBufferCapacity = 64)
    private val announced = MutableStateFlow<AppUser?>(null)

    override fun announcedUser(): AppUser? = announced.value

    override fun events(): Flow<UserEvent> = eventFlow

    override suspend fun update(event: UserEvent) = withContext(contextFacade.default) {
        if (event is UserEvent.LoginChanged) announced.value = event.user
        eventFlow.emit(event)
    }
}
