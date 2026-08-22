package ai.passman.domain.user.lock

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class UserActivityClockTest {

    private var nowMs = 1_000_000L
    private val clock = object : Clock {
        override fun now(): Instant = Instant.fromEpochMilliseconds(nowMs)
    }

    @Test
    fun `a fresh clock starts with no idle time`() {
        assertEquals(Duration.ZERO, UserActivityClock(clock).idleFor())
    }

    @Test
    fun `idle time is measured from the last touch`() {
        val activity = UserActivityClock(clock)

        nowMs += 90.seconds.inWholeMilliseconds
        assertEquals(90.seconds, activity.idleFor())

        activity.touch()
        assertEquals(Duration.ZERO, activity.idleFor())

        nowMs += 30.seconds.inWholeMilliseconds
        assertEquals(30.seconds, activity.idleFor())
    }

    /**
     * A clock moved backwards must not buy anyone extra unlocked time. Reported as "no idle time",
     * which restarts the countdown rather than extending it by however far the clock jumped.
     */
    @Test
    fun `a backwards clock jump reads as no idle time`() {
        val activity = UserActivityClock(clock)
        nowMs += 2.minutes.inWholeMilliseconds
        activity.touch()

        nowMs -= 10.minutes.inWholeMilliseconds

        assertEquals(Duration.ZERO, activity.idleFor())
    }
}
