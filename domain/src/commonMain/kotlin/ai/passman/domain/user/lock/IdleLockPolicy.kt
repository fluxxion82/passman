package ai.passman.domain.user.lock

import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/**
 * How long the app may sit untouched before the vault locks itself.
 *
 * One constant, in `domain`, because three places have to agree on it: the timer that enforces it,
 * any UI that ever explains it, and the tests. It is not user-configurable yet — when it becomes a
 * setting, this value stays as the default rather than being copied into the settings store.
 */
object IdleLockPolicy {
    val IDLE_LOCK_TIMEOUT: Duration = 3.minutes
}
