package ai.passman.viewmodel.lock

import ai.passman.domain.user.lock.InMemorySessionLockPersistence
import ai.passman.domain.user.lock.ObserveSessionLock
import ai.passman.domain.user.lock.RecordUserActivity
import ai.passman.domain.user.lock.UserActivityClock
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield

class SessionLockViewModelTest {

    private var nowMs = 5_000L
    private val clock = object : Clock {
        override fun now(): Instant = Instant.fromEpochMilliseconds(nowMs)
    }
    private val activityClock = UserActivityClock(clock)
    private val lockPersistence = InMemorySessionLockPersistence()
    private val viewModel = SessionLockViewModel(
        recordUserActivity = RecordUserActivity(activityClock),
        observeSessionLock = ObserveSessionLock(lockPersistence),
    )

    @Test
    fun `reporting activity resets the idle measurement the lock timer reads`() {
        nowMs += 30.seconds.inWholeMilliseconds
        assertEquals(30.seconds, activityClock.idleFor())

        viewModel.onUserActivity()

        assertEquals(Duration.ZERO, activityClock.idleFor())
    }

    @Test
    fun `a lock reaches the collector that owns navigation`() = runTest {
        var locked = false
        val collector = launch { viewModel.locks.first(); locked = true }
        yield()

        lockPersistence.update()
        yield()

        assertTrue(locked, "the navigation root has to hear about the lock")
        collector.cancel()
    }
}
