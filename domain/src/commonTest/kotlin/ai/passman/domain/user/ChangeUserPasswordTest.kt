package ai.passman.domain.user

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.user.exception.AuthFailure
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.domain.user.repository.UserRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

/**
 * A master-password change must never produce a credential the login path cannot match.
 *
 * Login and signup `trim()` the typed password before the KDF, so the credential on disk is always
 * the trimmed form. For a while this use case handed the new password to the repository *verbatim*
 * and checked nothing: a user who typed `"abc "` or accidentally submitted an empty field had that
 * stored, the next login trimmed it, nothing matched, and — because a successful change retires the
 * biometric enrolment — there was no second way in. These pin the two halves of the fix: what the
 * repository sees is trimmed, and what would be unusable never reaches it.
 */
class ChangeUserPasswordTest {

    @Test
    fun `both passwords reach the repository trimmed`() = runTest {
        val repository = RecordingUserRepository()

        changeUserPassword(repository)(request(old = " old", new = "  $ACCEPTABLE_NEW  "))

        assertEquals("old" to ACCEPTABLE_NEW, repository.changedWith)
    }

    /**
     * An empty new password is the lockout in its purest form — it is not even a weak credential,
     * it is no credential — so it is refused before the repository is asked to do anything.
     */
    @Test
    fun `an empty new password is refused before the repository is called`() = runTest {
        assertRefused(new = "")
    }

    /** Whitespace-only is empty once trimmed, which is the form the login path would compare. */
    @Test
    fun `a whitespace-only new password is refused before the repository is called`() = runTest {
        assertRefused(new = "   ")
    }

    @Test
    fun `a new password shorter than the signup minimum is refused`() = runTest {
        assertRefused(new = "short")
    }

    @Test
    fun `a new password made of one repeated character is refused`() = runTest {
        assertRefused(new = "a".repeat(ValidateSignUpCredentials.MIN_PASSWORD_LENGTH + 4))
    }

    /** Same rule signup applies; the username is the one logged in, not one the caller names. */
    @Test
    fun `a new password containing the signed-in username is refused`() = runTest {
        assertRefused(new = "ALICE-is-the-best-1234", username = "alice")
    }

    /** The refusal has to be something the user can act on, because it is what the dialog shows. */
    @Test
    fun `the refusal names the minimum length rather than a generic failure`() = runTest {
        val repository = RecordingUserRepository()

        val outcome = changeUserPassword(repository)(request(new = "short"))

        assertIs<Outcome.Error>(outcome)
        assertTrue(
            outcome.message.contains("${ValidateSignUpCredentials.MIN_PASSWORD_LENGTH} characters"),
            "expected an actionable reason, got \"${outcome.message}\"",
        )
    }

    @Test
    fun `a successful change upserts the user the repository returns`() = runTest {
        val returned = AppUser.LoggedIn("alice", Password("new-hash", "new-salt"))
        val repository = RecordingUserRepository(answer = Outcome.Success(returned))
        val preferences = RecordingUserPreferences("alice")

        val outcome = changeUserPassword(repository, preferences)(request())

        assertIs<Outcome.Success<Unit>>(outcome)
        assertEquals(returned, preferences.upserted)
    }

    @Test
    fun `a repository error is returned as-is and nothing is upserted`() = runTest {
        val error = Outcome.Error("Password is incorrect", AuthFailure.InvalidPassword)
        val repository = RecordingUserRepository(answer = error)
        val preferences = RecordingUserPreferences("alice")

        val outcome = changeUserPassword(repository, preferences)(request())

        assertEquals(error, outcome)
        assertNull(preferences.upserted)
    }

    private suspend fun assertRefused(new: String, username: String = "alice") {
        val repository = RecordingUserRepository()
        val preferences = RecordingUserPreferences(username)

        val outcome = changeUserPassword(repository, preferences)(request(new = new))

        assertIs<Outcome.Error>(outcome, "\"$new\" must not be accepted as a master password")
        assertEquals(AuthFailure.InvalidPassword, outcome.cause)
        assertNull(repository.changedWith, "\"$new\" must be refused before the repository is asked to change anything")
        assertNull(preferences.upserted, "a refused change must not touch the stored credential")
    }

    private fun changeUserPassword(
        repository: UserRepository,
        preferences: UserPreferences = RecordingUserPreferences("alice"),
    ) = ChangeUserPassword(
        userRepository = repository,
        userPreferences = preferences,
        validateSignUpCredentials = ValidateSignUpCredentials(),
    )

    private fun request(old: String = "old-master-password", new: String = ACCEPTABLE_NEW) =
        ChangeUserPassword.ChangePasswordRequest(oldPassword = old, newPassword = new)

    /** Records the pair it was asked to change to, and answers with [answer]. */
    private class RecordingUserRepository(
        private val answer: Outcome<AppUser> = Outcome.Error("not this test's business", AuthFailure.InvalidPassword),
    ) : UserRepository {
        var changedWith: Pair<String, String>? = null

        override suspend fun changeUserPassword(oldPassword: String, newPassword: String): Outcome<AppUser> {
            changedWith = oldPassword to newPassword
            return answer
        }

        override suspend fun signup(username: String, password: String): Outcome<AppUser> =
            throw UnsupportedOperationException("signup")

        override suspend fun login(username: String, password: String): Outcome<AppUser> =
            throw UnsupportedOperationException("login")

        override suspend fun bioLogin(username: String): Outcome<AppUser> =
            throw UnsupportedOperationException("bioLogin")

        override suspend fun verifyMasterPassword(username: String, password: String): Boolean =
            throw UnsupportedOperationException("verifyMasterPassword")

        override suspend fun logout() = throw UnsupportedOperationException("logout")
    }

    /** A signed-in account that remembers what was upserted; everything else fails loudly. */
    private class RecordingUserPreferences(userName: String) : UserPreferences {
        private val user = AppUser.LoggedIn(userName, Password("hash", "salt"))
        var upserted: AppUser? = null

        override suspend fun getUser(): AppUser = user

        override suspend fun upsert(user: AppUser) {
            upserted = user
        }

        override suspend fun getStoredCredentials(username: String): Password? = unsupported("getStoredCredentials")
        override suspend fun getUserState(): UserState? = unsupported("getUserState")
        override suspend fun setUserState(state: UserState): Unit = unsupported("setUserState")
        override suspend fun getSessionId(): String = unsupported("getSessionId")
        override suspend fun clear(): Unit = unsupported("clear")

        private fun unsupported(name: String): Nothing =
            throw UnsupportedOperationException("RecordingUserPreferences.$name was not configured for this test")
    }

    private companion object {
        const val ACCEPTABLE_NEW = "correct-horse-battery-staple"
    }
}
