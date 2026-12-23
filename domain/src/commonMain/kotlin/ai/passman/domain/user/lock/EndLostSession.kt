package ai.passman.domain.user.lock

import ai.passman.domain.base.Usecase
import ai.passman.domain.user.LogoutUser
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.persistences.UserEventPersistence
import ai.passman.domain.user.repository.UserPreferences
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Sends the user back to Login when a signed-in screen finds that no session exists, which happens
 * when Android restores the screens into a new process. It locks the way [IdleSessionLock] does,
 * and does nothing after a logout, because whatever ended that session already moves the screen.
 */
class EndLostSession(
    private val userEvents: UserEventPersistence,
    private val userPreferences: UserPreferences,
    private val logoutUser: LogoutUser,
    private val sessionLockPersistence: SessionLockPersistence,
) : Usecase<Unit, Unit> {
    private val mutex = Mutex()

    override suspend fun invoke(param: Unit) = mutex.withLock {
        // Logout announces Anonymous but keeps the remembered account for the login form. Read the
        // announcement last, because the idle lock can finish while the preferences are being read.
        val remembered = userPreferences.getUser()
        val user = userEvents.announcedUser() ?: remembered
        if (user == AppUser.Anonymous) return@withLock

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
