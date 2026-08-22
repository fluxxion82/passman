package ai.passman.domain.user.lock

import ai.passman.domain.crypto.model.EncryptedData
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.repository.CryptoPreferences
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.user.GetAppUser
import ai.passman.domain.user.LogoutUser
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.models.UserEvent
import ai.passman.domain.user.persistences.UserEventPersistence
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.domain.user.repository.UserRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

/**
 * The vault must lock itself when nobody is there, and must not lock while somebody is.
 *
 * Both halves matter. A lock that never fires leaves an unlocked vault on an unattended desk — the
 * defect this exists to fix. A lock that fires while the user is typing is worse than no feature,
 * because a password manager that throws away your session mid-edit is one people turn off.
 *
 * These tests run against the *real* [LogoutUser] and [GetAppUser] wired to fakes, not a stubbed
 * logout, because the interesting behaviour is the interplay: logging out emits
 * `LoginChanged(Anonymous)` into the very flow the timer is collecting, which cancels the timer's
 * own coroutine. Recording the lock afterwards is only safe because it happens under
 * `NonCancellable`; a test against a fake logout would not notice if that came off.
 */
class IdleSessionLockTest {

    @Test
    fun `the vault locks once the timeout passes with no activity`() = runTest {
        val world = world()

        world.start(this)
        advanceTimeBy(TIMEOUT + 1.seconds)
        runCurrent()

        assertEquals(1, world.repository.logouts, "expected exactly one logout")
        assertEquals(1, world.locks.size, "expected exactly one lock event")
        assertTrue(world.cryptoPreferences.keysCleared, "a lock is a full logout - session keys go too")
    }

    @Test
    fun `the vault does not lock a moment early`() = runTest {
        val world = world()

        world.start(this)
        advanceTimeBy(TIMEOUT - 1.seconds)
        runCurrent()

        assertEquals(0, world.repository.logouts)
    }

    /** Activity is the whole point: it has to push the deadline out, not merely reset a counter. */
    @Test
    fun `activity just before the deadline postpones the lock by the full timeout`() = runTest {
        val world = world()

        world.start(this)
        advanceTimeBy(TIMEOUT - 1.seconds)
        runCurrent()
        world.activityClock.touch()

        advanceTimeBy(2.seconds)
        runCurrent()
        assertEquals(0, world.repository.logouts, "the touch should have moved the deadline")

        advanceTimeBy(TIMEOUT)
        runCurrent()
        assertEquals(1, world.repository.logouts)
    }

    @Test
    fun `nothing locks while nobody is signed in`() = runTest {
        val world = world(initialUser = AppUser.Anonymous)

        world.start(this)
        advanceTimeBy(TIMEOUT * 3)
        runCurrent()

        assertEquals(0, world.repository.logouts)
        assertTrue(world.locks.isEmpty())
    }

    /**
     * A manual logout must not be followed by an automatic one. The timer sees `Anonymous` arrive
     * and stands down; if it instead kept counting it would call [LogoutUser] against a session
     * that is already gone and emit a lock event that sends an already-anonymous user to the login
     * screen a second time.
     */
    @Test
    fun `a manual logout stops the timer`() = runTest {
        val world = world()

        world.start(this)
        advanceTimeBy(1.minutes)
        runCurrent()
        world.userEvents.update(UserEvent.LoginChanged(AppUser.Anonymous))
        runCurrent()

        advanceTimeBy(TIMEOUT * 2)
        runCurrent()

        assertEquals(0, world.repository.logouts, "the timer, not the user, would have called this")
        assertTrue(world.locks.isEmpty())
    }

    @Test
    fun `signing in again starts a fresh deadline`() = runTest {
        val world = world()

        world.start(this)
        advanceTimeBy(TIMEOUT + 1.seconds)
        runCurrent()
        assertEquals(1, world.repository.logouts)

        world.userEvents.update(UserEvent.LoginChanged(loggedIn()))
        runCurrent()
        advanceTimeBy(TIMEOUT - 1.seconds)
        runCurrent()
        assertEquals(1, world.repository.logouts, "the second session should still be inside its window")

        advanceTimeBy(2.seconds)
        runCurrent()
        assertEquals(2, world.repository.logouts)
    }

    /**
     * Two sessions announced back to back must leave exactly one timer running. `collectLatest` is
     * what guarantees it; without it each announcement would start a loop and the vault would be
     * logged out once per loop.
     */
    @Test
    fun `a repeated sign-in does not start a second timer`() = runTest {
        val world = world()

        world.start(this)
        world.userEvents.update(UserEvent.LoginChanged(loggedIn()))
        world.userEvents.update(UserEvent.LoginChanged(loggedIn()))
        runCurrent()

        advanceTimeBy(TIMEOUT + 1.seconds)
        runCurrent()

        assertEquals(1, world.repository.logouts)
        assertEquals(1, world.locks.size)
    }

    // ---------------------------------------------------------------- fixture

    private fun TestScope.world(initialUser: AppUser = loggedIn()): World {
        // One clock for the timer and the activity stamp, reading the scheduler's virtual time, so
        // `advanceTimeBy` moves the deadline and the idle measurement together.
        val scheduler = testScheduler
        val clock = object : Clock {
            override fun now(): Instant = Instant.fromEpochMilliseconds(scheduler.currentTime)
        }
        return World(clock, initialUser)
    }

    private class World(clock: Clock, initialUser: AppUser) {
        val userEvents = FakeUserEvents()
        val preferences = FakeUserPreferences(initialUser)
        val repository = RecordingUserRepository()
        val cryptoPreferences = RecordingCryptoPreferences()
        val activityClock = UserActivityClock(clock)
        val lockPersistence = InMemorySessionLockPersistence()
        val locks = mutableListOf<Unit>()

        private val lock = IdleSessionLock(
            getAppUser = GetAppUser(userPreferences = preferences, userEvents = userEvents),
            logoutUser = LogoutUser(
                userPreferences = preferences,
                cryptoPreferences = cryptoPreferences,
                userRepository = repository,
                userEvents = userEvents,
            ),
            activityClock = activityClock,
            sessionLockPersistence = lockPersistence,
            timeout = TIMEOUT,
        )

        fun start(scope: TestScope) {
            scope.backgroundScope.launch { lockPersistence.events().toList(locks) }
            scope.backgroundScope.launch { lock.initialize() }
            scope.runCurrent()
        }
    }

    private class FakeUserEvents : UserEventPersistence {
        private val flow = MutableSharedFlow<UserEvent>(
            extraBufferCapacity = 64,
            onBufferOverflow = BufferOverflow.DROP_OLDEST,
        )

        override fun events(): Flow<UserEvent> = flow
        override suspend fun update(event: UserEvent) {
            flow.emit(event)
        }
    }

    private class FakeUserPreferences(private var user: AppUser) : UserPreferences {
        override suspend fun getUser(): AppUser = user
        override suspend fun clear() {
            user = AppUser.Anonymous
        }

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

        override suspend fun signup(username: String, password: String): Outcome<AppUser> = unused("signup")
        override suspend fun login(username: String, password: String): Outcome<AppUser> = unused("login")
        override suspend fun bioLogin(username: String): Outcome<AppUser> = unused("bioLogin")
        override suspend fun changeUserPassword(oldPassword: String, newPassword: String): Outcome<AppUser> =
            unused("changeUserPassword")

        override suspend fun verifyMasterPassword(username: String, password: String): Boolean =
            unused("verifyMasterPassword")

        private fun unused(name: String): Nothing =
            throw UnsupportedOperationException("the idle lock must never call UserRepository.$name")
    }

    private class RecordingCryptoPreferences : CryptoPreferences {
        var keysCleared = false
            private set

        override fun clearKeys() {
            keysCleared = true
        }

        override fun getEncryptedKey(): String? = null
        override fun setEncryptedKey(key: String?) = Unit
        override suspend fun getEncryptedData(): EncryptedData? = null
        override suspend fun setEncryptedData(cipherData: EncryptedData) = Unit
        override fun clearEncryptedData() = Unit
    }

    private companion object {
        val TIMEOUT = 3.minutes

        fun loggedIn() = AppUser.LoggedIn("alice", Password("hash", "salt"))
    }
}
