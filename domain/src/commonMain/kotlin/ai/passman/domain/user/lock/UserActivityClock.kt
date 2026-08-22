package ai.passman.domain.user.lock

import kotlin.concurrent.Volatile
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/**
 * When the person last did anything.
 *
 * [touch] is called from the platform shells on *every* pointer and key event, so it does the least
 * work that can answer the question: read the clock, store a `Long`. No coroutine, no allocation, no
 * lock — the field is `@Volatile` so the timer thread sees the write, and a lost race between two
 * touches a microsecond apart cannot matter to a three-minute deadline.
 *
 * Wall clock rather than [kotlin.time.TimeSource.Monotonic] deliberately: on Android the monotonic
 * source does not advance while the device is in deep sleep, so a phone asleep on a desk for an hour
 * would come back with the vault still unlocked. A wall clock counts that hour. The cost is that a
 * clock moved *backwards* would postpone the lock, which [idleFor] refuses to let happen.
 */
class UserActivityClock(
    private val clock: Clock = Clock.System,
) {
    @Volatile
    private var lastActivityMs: Long = clock.now().toEpochMilliseconds()

    fun touch() {
        lastActivityMs = clock.now().toEpochMilliseconds()
    }

    /**
     * Time since the last [touch], never negative.
     *
     * A backwards clock jump (manual change, NTP correction) would otherwise read as negative idle
     * time and push the deadline out by however far the clock moved — an attacker-friendly way to
     * keep a vault open. Treating it as "no idle time yet" restarts the three minutes instead.
     */
    fun idleFor(): Duration {
        val elapsed = clock.now().toEpochMilliseconds() - lastActivityMs
        return if (elapsed <= 0) Duration.ZERO else elapsed.milliseconds
    }
}
