package ai.passman.domain.user.lock

import ai.passman.domain.UnconfinedContexts
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.RecordingCryptoPreferences
import ai.passman.domain.crypto.RecordingSessionKeyCache
import ai.passman.domain.keystore.ClearCryptoKeys
import ai.passman.domain.keystore.FakeKeystoreRepository
import ai.passman.domain.user.FakeLoggedInUserPreferences
import ai.passman.domain.user.LogoutUser
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.models.UserEvent
import ai.passman.domain.user.persistences.InMemoryUserEventsPersistence
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.domain.user.repository.UserRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

class EndLostSessionTest {
    private val alice = AppUser.LoggedIn("alice", Password("hash", "salt"))
    private val events = InMemoryUserEventsPersistence(UnconfinedContexts)
    private val locks = InMemorySessionLockPersistence()
    private val keystore = FakeKeystoreRepository()
    private val crypto = RecordingCryptoPreferences()
    private val cache = RecordingSessionKeyCache()
    private val calls = mutableListOf<String>()
    private var remembered: AppUser = alice
    private var duringLogout: suspend () -> Unit = {}

    private val preferences = object : UserPreferences by FakeLoggedInUserPreferences() {
        override suspend fun getUser(): AppUser = remembered

        override suspend fun clear() {
            calls.add("clear")
        }
    }

    private val users = object : UserRepository {
        override suspend fun logout() {
            calls.add("logout")
            duringLogout()
        }

        override suspend fun login(username: String, password: String): Outcome<AppUser> = unused()
        override suspend fun bioLogin(username: String): Outcome<AppUser> = unused()
        override suspend fun signup(username: String, password: String): Outcome<AppUser> = unused()
        override suspend fun changeUserPassword(oldPassword: String, newPassword: String): Outcome<AppUser> = unused()
        override suspend fun verifyMasterPassword(username: String, password: String): Boolean = unused()

        private fun unused(): Nothing = error("Only logout is expected")
    }

    private val logout = LogoutUser(preferences, ClearCryptoKeys(keystore, crypto, cache), users, events)
    private val end = EndLostSession(events, logout, locks)

    private fun TestScope.observeLocks() {
        backgroundScope.launch(Dispatchers.Unconfined, start = CoroutineStart.UNDISPATCHED) {
            locks.events().collect { calls.add("lock") }
        }
    }

    private fun assertLockedOnce() {
        assertEquals(listOf("logout", "clear", "lock"), calls)
        assertEquals(1, keystore.keyStoreClears)
        assertEquals(1, cache.clears)
        assertTrue(crypto.keysCleared)
        assertEquals(AppUser.Anonymous, events.announcedUser())
    }

    @Test
    fun rememberedUserLocksAfterFullLogout() = runTest {
        observeLocks()
        end(Unit)
        assertLockedOnce()
    }

    @Test
    fun announcedLoginTakesPrecedenceOverPreferences() = runTest {
        remembered = AppUser.Anonymous
        events.update(UserEvent.LoginChanged(alice))
        observeLocks()
        end(Unit)
        assertLockedOnce()
    }

    @Test
    fun announcedLoginAfterLogoutEndsSessionAndLocksOnce() = runTest {
        events.update(UserEvent.LoginChanged(AppUser.Anonymous))
        events.update(UserEvent.LoginChanged(alice))
        observeLocks()
        end(Unit)
        assertLockedOnce()
    }

    @Test
    fun explicitLogoutPreventsAnotherLogoutOrLock() = runTest {
        observeLocks()
        logout(true)
        assertEquals(alice, preferences.getUser())
        end(Unit)
        assertEquals(listOf("logout", "clear"), calls)
        assertEquals(1, cache.clears)
    }

    @Test
    fun announcedAnonymousPreventsLogoutAndLock() = runTest {
        events.update(UserEvent.LoginChanged(AppUser.Anonymous))
        observeLocks()
        end(Unit)
        assertTrue(calls.isEmpty())
    }

    @Test
    fun anonymousRememberedUserWithoutAnnouncementEndsSessionAndLocksOnce() = runTest {
        remembered = AppUser.Anonymous
        observeLocks()
        end(Unit)
        assertLockedOnce()
    }

    @Test
    fun logoutFailureStillLocksAndPropagates() = runTest {
        duringLogout = { error("logout failed") }
        observeLocks()
        val failure = assertFailsWith<IllegalStateException> { end(Unit) }
        assertEquals("logout failed", failure.message)
        assertEquals(listOf("logout", "lock"), calls)
    }

    @Test
    fun concurrentCallsLockOnce() = runTest {
        val release = CompletableDeferred<Unit>()
        duringLogout = { release.await() }
        observeLocks()
        val first = launch(start = CoroutineStart.UNDISPATCHED) { end(Unit) }
        val second = launch(start = CoroutineStart.UNDISPATCHED) { end(Unit) }
        release.complete(Unit)
        first.join()
        second.join()
        assertLockedOnce()
    }

    @Test
    fun cancellingCallerDuringLogoutStillLocks() = runTest {
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        duringLogout = {
            entered.complete(Unit)
            release.await()
        }
        observeLocks()
        val caller = launch { end(Unit) }
        entered.await()
        caller.cancel()
        release.complete(Unit)
        caller.join()
        assertTrue(caller.isCancelled)
        assertLockedOnce()
    }
}
