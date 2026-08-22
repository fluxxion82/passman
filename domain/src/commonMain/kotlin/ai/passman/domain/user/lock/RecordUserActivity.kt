package ai.passman.domain.user.lock

/**
 * The platform shells' way of saying "the person is still here".
 *
 * Not a [ai.passman.domain.base.Usecase]: that interface is `suspend`, and this is called from a
 * pointer-event callback on the UI thread thousands of times a session. Launching a coroutine per
 * mouse move to store one `Long` would be the expensive part of the feature.
 */
class RecordUserActivity(
    private val activityClock: UserActivityClock,
) {
    operator fun invoke() = activityClock.touch()
}
