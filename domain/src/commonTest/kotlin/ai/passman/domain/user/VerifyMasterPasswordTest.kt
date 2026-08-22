package ai.passman.domain.user

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.repository.UserRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

/**
 * The stored credential is always the *trimmed* password (login and signup trim before the KDF), so
 * a re-authentication check has to compare the same form or a correct password with a stray space
 * around it is reported as wrong.
 */
class VerifyMasterPasswordTest {

    @Test
    fun `the password is trimmed before it is compared`() = runTest {
        val repository = RecordingUserRepository(accepts = "secret")

        assertTrue(verifyMasterPassword(repository)("  secret  "))
        assertEquals("alice" to "secret", repository.verifiedWith)
    }

    /** Nothing to compare: a blank answer is a no without a KDF run. */
    @Test
    fun `a whitespace-only password is refused without consulting the repository`() = runTest {
        val repository = RecordingUserRepository(accepts = "secret")

        assertFalse(verifyMasterPassword(repository)("   "))
        assertNull(repository.verifiedWith)
    }

    @Test
    fun `an empty password is refused without consulting the repository`() = runTest {
        val repository = RecordingUserRepository(accepts = "secret")

        assertFalse(verifyMasterPassword(repository)(""))
        assertNull(repository.verifiedWith)
    }

    @Test
    fun `nobody signed in is a no without consulting the repository`() = runTest {
        val repository = RecordingUserRepository(accepts = "secret")
        val useCase = VerifyMasterPassword(repository, FakeLoggedInUserPreferences(AppUser.Anonymous))

        assertFalse(useCase("secret"))
        assertNull(repository.verifiedWith)
    }

    private fun verifyMasterPassword(repository: UserRepository) =
        VerifyMasterPassword(repository, FakeLoggedInUserPreferences("alice"))

    private class RecordingUserRepository(private val accepts: String) : UserRepository {
        var verifiedWith: Pair<String, String>? = null

        override suspend fun verifyMasterPassword(username: String, password: String): Boolean {
            verifiedWith = username to password
            return password == accepts
        }

        override suspend fun signup(username: String, password: String): Outcome<AppUser> =
            throw UnsupportedOperationException("signup")

        override suspend fun login(username: String, password: String): Outcome<AppUser> =
            throw UnsupportedOperationException("login")

        override suspend fun bioLogin(username: String): Outcome<AppUser> =
            throw UnsupportedOperationException("bioLogin")

        override suspend fun changeUserPassword(oldPassword: String, newPassword: String): Outcome<AppUser> =
            throw UnsupportedOperationException("changeUserPassword")

        override suspend fun logout() = throw UnsupportedOperationException("logout")
    }
}
