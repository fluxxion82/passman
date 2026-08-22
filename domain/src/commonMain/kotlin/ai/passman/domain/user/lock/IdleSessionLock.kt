package ai.passman.domain.user.lock

import ai.passman.domain.base.invoke
import ai.passman.domain.initialization.AppInitializer
import ai.passman.domain.user.GetAppUser
import ai.passman.domain.user.LogoutUser
import ai.passman.domain.user.models.AppUser
import kotlin.time.Duration
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.withContext

/**
 * Locks the vault when the app has been sitting untouched for [timeout].
 *
 * An unlocked password manager on an unattended machine is the failure this closes: until now the
 * only way out of a session was the drawer's Logout, so a vault opened once stayed open until the
 * process died.
 *
 * **A lock IS a logout.** It calls the same [LogoutUser] the drawer calls, with the same `true`, so
 * the session scope closes, the vault session key is zeroed and the crypto preferences are cleared —
 * one teardown path, not a second one that might miss something. Biometric enrolment lives in its
 * own preference node and survives, so the way back in is exactly the way in after a manual logout:
 * the login screen, with the fingerprint prompt raised on arrival if the account is enrolled.
 *
 * **Started once, at app start**, as an [AppInitializer]: `InitializeApplication` launches it on the
 * default dispatcher and never joins it, so the collect below runs for the life of the process. It
 * follows the user rather than being told about logins, so a session that begins any way at all —
 * password, biometric, signup — is covered without a caller remembering to arm anything.
 *
 * On Android the timer keeps counting while the app is backgrounded, which is deliberate: a phone
 * put in a pocket is exactly the case the lock is for. If the process is killed first the session is
 * gone anyway; if it survives, the lock fires in the background and the login screen is what the
 * user comes back to.
 */
class IdleSessionLock(
    private val getAppUser: GetAppUser,
    private val logoutUser: LogoutUser,
    private val activityClock: UserActivityClock,
    private val sessionLockPersistence: SessionLockPersistence,
    private val timeout: Duration = IdleLockPolicy.IDLE_LOCK_TIMEOUT,
) : AppInitializer {

    override suspend fun initialize() {
        // collectLatest, not collect: every announcement of a session cancels the timer for the
        // previous one. With a plain collect, two LoginChanged events would leave two loops running
        // and the vault would be logged out once per loop.
        getAppUser().collectLatest { user ->
            if (!user.hasSession()) return@collectLatest

            // Arriving at a session counts as activity. Without this the deadline would be measured
            // from whenever the clock happened to be constructed — for the first session of a
            // process, from app start, which can already be minutes in the past.
            activityClock.touch()

            while (true) {
                val remaining = timeout - activityClock.idleFor()
                if (remaining > Duration.ZERO) {
                    // Re-checked after every sleep rather than trusted: `delay` does not run while
                    // an Android device is in deep sleep, but the wall clock does, so the loop can
                    // wake up already past the deadline and must notice.
                    delay(remaining)
                    continue
                }

                // NonCancellable, because logging out emits LoginChanged(Anonymous) into the very
                // flow this collector is subscribed to — collectLatest then cancels this block, and
                // a plain call would be killed before the lock event was ever recorded. The user
                // would be logged out with nothing to tell the UI why the screen should change.
                withContext(NonCancellable) {
                    logoutUser(true)
                    sessionLockPersistence.update()
                }
                return@collectLatest
            }
        }
    }

    /** Signup lands on [AppUser.AccountCreated]; both forms hold an open vault session. */
    private fun AppUser.hasSession(): Boolean = when (this) {
        is AppUser.LoggedIn, is AppUser.AccountCreated -> true
        AppUser.Anonymous -> false
    }
}
