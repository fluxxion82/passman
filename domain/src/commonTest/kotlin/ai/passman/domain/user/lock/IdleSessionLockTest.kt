package ai.passman.domain.user.lock

import ai.passman.domain.base.CoroutineScopeFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.RecordingCryptoPreferences
import ai.passman.domain.crypto.RecordingSessionKeyCache
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.keystore.ClearCryptoKeys
import ai.passman.domain.keystore.FakeKeystoreRepository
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
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.CoroutineScope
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

    /** The idle lock is the second trigger for the same teardown, and it must reach as far. */
    @Test
    fun `an idle lock drops the key caches a logout drops`() = runTest {
        val world = world()

        world.start(this)
        advanceTimeBy(TIMEOUT + 1.seconds)
        runCurrent()

        assertEquals(1, world.keystore.keyStoreClears, "the unlocked keystore outlived the lock")
        assertEquals(1, world.keyCache.clears, "the post-quantum private keys outlived the lock")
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

    /**
     * A lock that nobody was listening for still has to reach the UI.
     *
     * The timer does not care what the screen is doing: on Android it can fire while the activity is
     * being recreated, and on any platform before the navigation root has subscribed. With a
     * replay-0 flow that event simply vanished, and the user came back to a Home screen whose
     * session had been destroyed minutes earlier.
     */
    @Test
    fun `a lock that fires before anyone is listening is delivered to the next collector`() = runTest {
        val world = world(collectLocks = false)

        world.start(this)
        advanceTimeBy(TIMEOUT + 1.seconds)
        runCurrent()
        assertEquals(1, world.repository.logouts)

        val late = mutableListOf<Unit>()
        backgroundScope.launch { world.lockPersistence.events().toList(late) }
        runCurrent()

        assertEquals(1, late.size, "the navigation root subscribed late and must still be told")
    }

    /** ...but it must not throw the user out of the session they started afterwards. */
    @Test
    fun `a new session clears a lock the UI never consumed`() = runTest {
        val world = world(collectLocks = false)

        world.start(this)
        advanceTimeBy(TIMEOUT + 1.seconds)
        runCurrent()
        world.userEvents.update(UserEvent.LoginChanged(loggedIn()))
        runCurrent()

        val late = mutableListOf<Unit>()
        backgroundScope.launch { world.lockPersistence.events().toList(late) }
        runCurrent()

        assertTrue(late.isEmpty(), "the stale lock belongs to the session that ended, not this one")
    }

    /**
     * A collector that dies takes the whole feature with it — no lock for the rest of the process,
     * and nothing on screen to say so. The watch re-subscribes instead.
     */
    @Test
    fun `the timer recovers when the user flow fails`() = runTest {
        val world = world(failFirstCollection = true)

        world.start(this)
        // The first subscription throws immediately; the re-subscribe is behind a short delay.
        advanceTimeBy(2.seconds)
        runCurrent()
        world.userEvents.update(UserEvent.LoginChanged(loggedIn()))
        runCurrent()

        advanceTimeBy(TIMEOUT + 1.seconds)
        runCurrent()

        assertEquals(1, world.repository.logouts, "a failed subscription must not end the feature")
    }

    /**
     * Winding the clock back must not buy unlocked time. Reporting zero idle is not enough on its
     * own — the stamp has to move too, or every later measurement reads zero as well and the vault
     * stays open until the clock catches up.
     */
    @Test
    fun `a backwards clock jump does not postpone the lock`() = runTest {
        val world = world()

        world.start(this)
        advanceTimeBy(1.minutes)
        runCurrent()
        // A clock rolled back an hour, expressed the way the class would actually meet it: activity
        // was stamped while the clock read an hour later than it does now.
        world.clock.offsetMs = 1.hours.inWholeMilliseconds
        world.activityClock.touch()
        world.clock.offsetMs = 0

        // The countdown restarts from the moment the jump is noticed, so the lock lands within two
        // timeouts of the rollback — not the hour the future-dated stamp would otherwise have bought.
        advanceTimeBy(TIMEOUT * 2 + 1.seconds)
        runCurrent()

        assertEquals(1, world.repository.logouts, "an hour in the future must not mean an hour unlocked")
        assertTrue(
            testScheduler.currentTime < 1.hours.inWholeMilliseconds,
            "the lock has to happen long before the clock catches up with the stamp",
        )
    }

    // ---------------------------------------------------------------- fixture

    private fun TestScope.world(
        initialUser: AppUser = loggedIn(),
        collectLocks: Boolean = true,
        failFirstCollection: Boolean = false,
    ): World {
        // One clock for the timer and the activity stamp, reading the scheduler's virtual time, so
        // `advanceTimeBy` moves the deadline and the idle measurement together.
        val scheduler = testScheduler
        return World(TestClock { scheduler.currentTime }, initialUser, collectLocks, failFirstCollection)
            .also { it.build(this) }
    }

    /** Virtual time, plus an offset so a test can express a clock that jumped. */
    private class TestClock(private val currentTimeMs: () -> Long) : Clock {
        var offsetMs: Long = 0
        override fun now(): Instant = Instant.fromEpochMilliseconds(currentTimeMs() + offsetMs)
    }

    private class World(
        val clock: TestClock,
        initialUser: AppUser,
        private val collectLocks: Boolean = true,
        failFirstCollection: Boolean = false,
    ) {
        val userEvents = FakeUserEvents(failFirstCollection)
        val preferences = FakeUserPreferences(initialUser)
        val repository = RecordingUserRepository()
        val cryptoPreferences = RecordingCryptoPreferences()
        val keystore = FakeKeystoreRepository()
        val keyCache = RecordingSessionKeyCache()
        val activityClock = UserActivityClock(clock)
        val lockPersistence = InMemorySessionLockPersistence()
        val locks = mutableListOf<Unit>()

        lateinit var lock: IdleSessionLock
            private set

        fun build(scope: TestScope) {
            lock = IdleSessionLock(
                getAppUser = GetAppUser(userPreferences = preferences, userEvents = userEvents),
                logoutUser = LogoutUser(
                    userPreferences = preferences,
                    clearCryptoKeys = ClearCryptoKeys(keystore, cryptoPreferences, keyCache),
                    userRepository = repository,
                    userEvents = userEvents,
                ),
                activityClock = activityClock,
                sessionLockPersistence = lockPersistence,
                scopeFacade = BackgroundScopeFacade(scope.backgroundScope),
                timeout = TIMEOUT,
            )
        }

        /**
         * `initialize()` is *called*, not launched — the point is that it returns. It runs inside
         * `InitializeApplication`'s joining `coroutineScope`, under `runBlocking` in Android's
         * `Application.onCreate`, so a version of it that collected inline would hang the app on
         * launch. If this ever regresses, `runTest` fails on its own deadline rather than passing.
         */
        suspend fun start(scope: TestScope) {
            if (collectLocks) scope.backgroundScope.launch { lockPersistence.events().toList(locks) }
            lock.initialize()
            scope.runCurrent()
        }
    }

    /** Hands the timer the test's own background scope, which `runTest` cancels at the end. */
    private class BackgroundScopeFacade(override val globalScope: CoroutineScope) : CoroutineScopeFacade {
        override var transferScope: CoroutineScope = globalScope
    }

    private class FakeUserEvents(private val failFirstCollection: Boolean = false) : UserEventPersistence {
        private val flow = MutableSharedFlow<UserEvent>(
            extraBufferCapacity = 64,
            onBufferOverflow = BufferOverflow.DROP_OLDEST,
        )
        private var collections = 0

        override fun events(): Flow<UserEvent> = flow {
            collections++
            if (failFirstCollection && collections == 1) error("the user flow died")
            emitAll(this@FakeUserEvents.flow)
        }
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

    private companion object {
        val TIMEOUT = 3.minutes

        fun loggedIn() = AppUser.LoggedIn("alice", Password("hash", "salt"))
    }
}
