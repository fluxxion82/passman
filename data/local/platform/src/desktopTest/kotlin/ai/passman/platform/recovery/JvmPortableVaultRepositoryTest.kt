package ai.passman.platform.recovery

import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.settings.exception.PortableVaultFailure
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.vault.JvmPortableCmsVaultFormat
import ai.passman.repo.Platform
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import java.nio.file.Files
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.dsl.module

class JvmPortableVaultRepositoryTest {

    private val root = Files.createTempDirectory("portable-vault-repository-test").toFile()
    private val platform = object : Platform() {
        override fun getLocalPath(): String = root.absolutePath
    }
    private val preferences = FakePreferences()
    private val session = VaultSession()
    private val recovery = JvmPortableVaultRecovery(platform, JvmSecureRandomService())
    private val repository = JvmPortableVaultRepository(
        preferences,
        recovery,
        JvmPortableCmsVaultFormat(recovery),
        JvmPasswordDatabaseStorage(platform),
    )
    private var startedKoin = false

    @BeforeTest
    fun setUp() {
        startKoin {
            modules(module { scope(named("sessionScope")) { scoped(named(VAULT_SESSION_HANDLE)) { session } } })
        }
        startedKoin = true
    }

    @AfterTest
    fun tearDown() {
        try {
            if (startedKoin) stopKoin()
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `getAccess propagates cancellation while reading the user`() =
        assertReadCancellation(repository::getAccess)

    @Test
    fun `upgradeToBip39Phrase propagates cancellation while reading the user`() =
        assertReadCancellation(repository::upgradeToBip39Phrase)

    @Test
    fun `getAccess maps a user read exception to PortableVaultFailure`() =
        assertReadFailure(repository::getAccess)

    @Test
    fun `upgradeToBip39Phrase maps a user read exception to PortableVaultFailure`() =
        assertReadFailure(repository::upgradeToBip39Phrase)

    @Test
    fun missingRecordDirectsTheUserToTheListWithoutCreatingKeys() = runTest {
        preferences.user.complete(AppUser.LoggedIn("work", Password("h", "s")))
        val key = PasswordVaultCipher().createSession("login").sessionKey
        try {
            session.bind(key)
            val error = assertIs<Outcome.Error>(repository.getAccess())
            assertEquals("Open your password list first", error.message)
            assertTrue(!root.resolve("keystore").exists())
        } finally {
            key.destroy()
        }
    }

    private fun assertReadCancellation(call: suspend () -> Outcome<PortableVaultAccess>) = runTest {
        var returned: Outcome<PortableVaultAccess>? = null
        var cancellation: CancellationException? = null
        // The job stays cancelled even if the repository swallows the exception.
        val job = launch {
            try {
                returned = call()
            } catch (e: CancellationException) {
                cancellation = e
            }
        }
        preferences.readStarted.await()
        job.cancelAndJoin()

        assertNotNull(cancellation, "Expected the repository call to throw CancellationException")
        assertNull(returned)
    }

    private fun assertReadFailure(call: suspend () -> Outcome<PortableVaultAccess>) = runTest {
        preferences.user.completeExceptionally(IllegalStateException("user read failed"))

        val outcome = call()

        assertTrue(preferences.readStarted.isCompleted)
        assertIs<PortableVaultFailure>(assertIs<Outcome.Error>(outcome).cause)
    }

    private class FakePreferences : UserPreferences {
        val readStarted = CompletableDeferred<Unit>()
        val user = CompletableDeferred<AppUser>()

        override suspend fun getUser(): AppUser {
            readStarted.complete(Unit)
            return user.await()
        }

        override suspend fun getSessionId(): String = "portable-vault-test"
        override suspend fun upsert(user: AppUser) {}
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) {}
        override suspend fun clear() {}
    }
}
