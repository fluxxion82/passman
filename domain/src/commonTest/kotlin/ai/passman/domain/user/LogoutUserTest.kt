package ai.passman.domain.user

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.RecordingCryptoPreferences
import ai.passman.domain.crypto.RecordingSessionKeyCache
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.keystore.ClearCryptoKeys
import ai.passman.domain.keystore.FakeKeystoreRepository
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.models.UserEvent
import ai.passman.domain.user.persistences.UserEventPersistence
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.domain.user.repository.UserRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.test.runTest

/** Logout closed the session scope and left the key caches that outlive it fully populated. */
class LogoutUserTest {

    private val preferences = RecordingUserPreferences()
    private val repository = RecordingUserRepository()
    private val events = RecordingUserEvents()
    private val cryptoPreferences = RecordingCryptoPreferences()
    private val keystore = FakeKeystoreRepository()
    private val keyCache = RecordingSessionKeyCache()

    private val logoutUser = LogoutUser(
        userPreferences = preferences,
        clearCryptoKeys = ClearCryptoKeys(keystore, cryptoPreferences, keyCache),
        userRepository = repository,
        userEvents = events,
    )

    @Test
    fun `a full logout drops every key cache`() = runTest {
        logoutUser(true)

        assertTrue(cryptoPreferences.keysCleared)
        assertEquals(1, keystore.keyStoreClears)
        assertEquals(1, keyCache.clears)
    }

    /** A partial logout keeps the session usable; tearing the caches down would break it. */
    @Test
    fun `a partial logout leaves the key caches alone`() = runTest {
        logoutUser(false)

        assertEquals(1, repository.logouts, "a partial logout is still a logout")
        assertTrue(!cryptoPreferences.keysCleared)
        assertEquals(0, keystore.keyStoreClears)
        assertEquals(0, keyCache.clears)
    }

    @Test
    fun `the session is announced anonymous on the way out`() = runTest {
        logoutUser(true)

        assertEquals(UserEvent.LoginChanged(AppUser.Anonymous), events.emitted.single())
    }

    private class RecordingUserPreferences : UserPreferences {
        var clears = 0
            private set

        override suspend fun clear() {
            clears++
        }

        override suspend fun getUser(): AppUser = AppUser.LoggedIn("alice", Password("hash", "salt"))
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId(): String = "session"
    }

    private class RecordingUserRepository : UserRepository {
        var logouts = 0
            private set

        override suspend fun logout() {
            logouts++
        }

        override suspend fun signup(username: String, password: String): Outcome<AppUser> = unused()
        override suspend fun login(username: String, password: String): Outcome<AppUser> = unused()
        override suspend fun bioLogin(username: String): Outcome<AppUser> = unused()
        override suspend fun changeUserPassword(oldPassword: String, newPassword: String): Outcome<AppUser> = unused()
        override suspend fun verifyMasterPassword(username: String, password: String): Boolean = unused()

        private fun unused(): Nothing = throw UnsupportedOperationException("logging out calls nothing else")
    }

    private class RecordingUserEvents : UserEventPersistence {
        val emitted = mutableListOf<UserEvent>()

        override suspend fun update(event: UserEvent) {
            emitted += event
        }

        override fun events(): Flow<UserEvent> = emptyFlow()
    }
}
