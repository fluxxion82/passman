package ai.passman.domain.user.lock

import ai.passman.domain.base.Usecase
import ai.passman.domain.user.LogoutUser
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.persistences.UserEventPersistence
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Sends the user back to Login when a signed-in screen finds that no session exists.
 * Only an explicit [AppUser.Anonymous] announcement from logout or [IdleSessionLock]
 * suppresses logout and the lock event.
 */
class EndLostSession(
    private val userEvents: UserEventPersistence,
    private val logoutUser: LogoutUser,
    private val sessionLockPersistence: SessionLockPersistence,
) : Usecase<Unit, Unit> {
    private val mutex = Mutex()

    override suspend fun invoke(param: Unit) = mutex.withLock {
        // A restored screen can have no announcement yet. The caller already checked the account.
        if (userEvents.announcedUser() == AppUser.Anonymous) return@withLock

        // Navigation can clear the calling view model while logout is still in progress.
        withContext(NonCancellable) {
            try {
                logoutUser(true)
            } finally {
                sessionLockPersistence.update()
            }
        }
    }
}
