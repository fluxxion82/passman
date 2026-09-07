package ai.passman.domain.user

import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.models.UserEvent
import ai.passman.domain.user.persistences.UserEventPersistence
import ai.passman.domain.user.repository.UserPreferences
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.test.runTest

/**
 * A read that used to announce `LoginChanged`, so every login published two — `LoginUser` emits
 * one, then calls this — and each is an `IdleSessionLock` restart. Only a login or logout may.
 */
class GetUserStateTest {

    private val events = RecordingUserEvents()

    @Test
    fun `reading the state announces no login change`() = runTest {
        val state = GetUserState(FakePreferences(loggedIn()), events).invoke(Unit)

        assertEquals(UserState.LoggedIn, state)
        assertEquals(emptyList(), events.recorded, "a read is not a login")
    }

    @Test
    fun `repeated reads stay silent`() = runTest {
        val useCase = GetUserState(FakePreferences(loggedIn()), events)

        useCase.invoke(Unit)
        useCase.invoke(Unit)
        useCase.invoke(Unit)

        assertEquals(emptyList(), events.recorded)
    }

    @Test
    fun `an anonymous account reads back as Anonymous`() = runTest {
        val state = GetUserState(FakePreferences(AppUser.Anonymous), events).invoke(Unit)

        assertEquals(UserState.Anonymous, state)
        assertEquals(emptyList(), events.recorded)
    }

    @Test
    fun `a cached state wins over the default for a logged-in account`() = runTest {
        val cached = UserState.PendingActive()
        val preferences = FakePreferences(loggedIn(), cachedState = cached)

        assertEquals(cached, GetUserState(preferences, events).invoke(Unit))
    }

    private fun loggedIn() = AppUser.LoggedIn("alice", Password("hash", "salt"))

    private class FakePreferences(
        private val user: AppUser,
        private val cachedState: UserState? = null,
    ) : UserPreferences {
        override suspend fun getUser(): AppUser = user
        override suspend fun getUserState(): UserState? = cachedState

        override suspend fun upsert(user: AppUser): Unit = unsupported("upsert")
        override suspend fun getStoredCredentials(username: String): Password? = unsupported("getStoredCredentials")
        override suspend fun setUserState(state: UserState): Unit = unsupported("setUserState")
        override suspend fun getSessionId(): String = unsupported("getSessionId")
        override suspend fun clear(): Unit = unsupported("clear")

        private fun unsupported(name: String): Nothing =
            throw UnsupportedOperationException("FakePreferences.$name was not configured for this test")
    }

    private class RecordingUserEvents : UserEventPersistence {
        val recorded = mutableListOf<UserEvent>()
        override fun events(): Flow<UserEvent> = emptyFlow()
        override suspend fun update(event: UserEvent) {
            recorded += event
        }
    }
}
