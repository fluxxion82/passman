package ai.passman.platform.recovery

import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.domain.base.defaultContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.settings.exception.PortableVaultFailure
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.PortableVaultStatus
import ai.passman.domain.settings.model.PortableVaultUpgradeProposal
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.vault.JvmPortableCmsVaultFormat
import ai.passman.platform.vault.LegacyVaultWriter
import ai.passman.platform.vault.VaultKind
import ai.passman.repo.Platform
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import java.nio.file.Files
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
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
    private val format = JvmPortableCmsVaultFormat(recovery)
    private val storage = JvmPasswordDatabaseStorage(platform)
    private val repository = JvmPortableVaultRepository(preferences, recovery, format, storage, defaultContextFacade())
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
    fun `proposeUpgrade propagates cancellation while reading the user`() =
        assertReadCancellation(repository::proposeUpgrade)

    @Test
    fun `getAccess maps a user read exception to PortableVaultFailure`() =
        assertReadFailure(repository::getAccess)

    @Test
    fun `proposeUpgrade maps a user read exception to PortableVaultFailure`() =
        assertReadFailure(repository::proposeUpgrade)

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

    @Test
    fun `commitUpgrade propagates cancellation while reading the user`() =
        assertReadCancellation { repository.commitUpgrade(object : PortableVaultUpgradeProposal("unused") {}) }

    @Test
    fun `commitUpgrade maps a user read exception to PortableVaultFailure`() =
        assertReadFailure { repository.commitUpgrade(object : PortableVaultUpgradeProposal("unused") {}) }

    private suspend fun access(): PortableVaultAccess =
        assertIs<Outcome.Success<PortableVaultAccess>>(repository.getAccess()).value

    @Test
    fun `status follows the live file without withholding the secret or converting an import`() = runTest {
        preferences.user.complete(AppUser.LoggedIn("work", Password("h", "s")))
        val cipher = PasswordVaultCipher()
        val key = cipher.createSession("login").sessionKey
        try {
            session.bind(key)
            val sealed = format.seal("work", "[]".encodeToByteArray(), key)
            storage.create("work", sealed)
            val ready = access()
            assertEquals(PortableVaultStatus.Ready, ready.status)
            assertNull(ready.previousRecoveryPassword)
            assertNull(ready.pkcs12Path)
            assertNull(ready.certificatePath)

            val imported = cipher.encryptVault("[]".encodeToByteArray(), key)
            storage.write("work", imported)
            assertEquals(ready.copy(status = PortableVaultStatus.NotConverted), access())
            assertContentEquals(imported, storage.read("work"))

            sealed[sealed.lastIndex] = (sealed.last().toInt() xor 1).toByte()
            storage.write("work", sealed)
            assertEquals(ready.copy(status = PortableVaultStatus.Unreadable), access())
            assertContentEquals(sealed, storage.read("work"))
            storage.delete("work")
            assertEquals(ready.copy(status = PortableVaultStatus.Unreadable), access())
        } finally {
            session.destroy()
        }
    }

    @Test
    fun `losing a proposal leaves the converted vault on the old password until a new proposal is confirmed`() = runTest {
        preferences.user.complete(AppUser.LoggedIn("work", Password("h", "s")))
        val key = PasswordVaultCipher().createSession("login").sessionKey
        try {
            session.bind(key)
            val writer = LegacyVaultWriter(root, "work")
            val password = writer.install(1, key)
            val rsa = writer.seal("[]".encodeToByteArray())
            storage.create("work", rsa)
            val old = access()
            assertEquals(PortableVaultStatus.NeedsP12, old.status)
            assertEquals(writer.p12.absolutePath, old.pkcs12Path)
            assertEquals(writer.crt.absolutePath, old.certificatePath)
            assertNull(old.previousRecoveryPassword)
            assertContentEquals(rsa, storage.read("work"))

            val abandoned = assertIs<Outcome.Success<PortableVaultUpgradeProposal>>(repository.proposeUpgrade()).value
            assertTrue(Bip39RecoveryPhrase.isValid(abandoned.phrase))
            assertFalse(abandoned.toString().contains(abandoned.phrase))
            assertEquals(VaultKind.Current, format.kind(storage.read("work")))
            val before = writer.record.readBytes()
            val freshRecovery = JvmPortableVaultRecovery(platform, JvmSecureRandomService())
            val reopened = JvmPortableVaultRepository(
                preferences, freshRecovery, JvmPortableCmsVaultFormat(freshRecovery),
                JvmPasswordDatabaseStorage(platform), defaultContextFacade(),
            )
            val converted = assertIs<Outcome.Success<PortableVaultAccess>>(reopened.getAccess()).value
            assertEquals(old.copy(status = PortableVaultStatus.Ready), converted)
            val saved = assertIs<Outcome.Success<PortableVaultUpgradeProposal>>(reopened.proposeUpgrade()).value
            assertTrue(saved.phrase != abandoned.phrase)
            assertContentEquals(before, writer.record.readBytes())
            assertEquals(password, access().recoveryPassword)
            assertIs<Outcome.Success<Unit>>(reopened.commitUpgrade(saved))
            val upgraded = access()
            assertEquals(PortableVaultStatus.Ready, upgraded.status)
            assertTrue(saved.phrase == upgraded.recoveryPassword)
            assertEquals(password, upgraded.previousRecoveryPassword)
            assertIs<Outcome.Error>(repository.commitUpgrade(abandoned))
            assertEquals(upgraded, access())

            storage.write("work", rsa)
            assertEquals(upgraded.copy(status = PortableVaultStatus.NeedsP12), access())
            assertContentEquals(rsa, storage.read("work"))
            assertTrue(writer.p12.delete())
            assertEquals(upgraded.copy(status = PortableVaultStatus.Unreadable, pkcs12Path = null), access())
        } finally {
            session.destroy()
        }
    }

    @Test
    fun `pending upgrade finishes with the already saved phrase`() = runTest {
        preferences.user.complete(AppUser.LoggedIn("work", Password("h", "s")))
        val key = PasswordVaultCipher().createSession("login").sessionKey
        try {
            session.bind(key)
            val writer = LegacyVaultWriter(root, "work")
            val password = writer.install(1, key)
            storage.create("work", writer.seal("[]".encodeToByteArray()))
            val proposal = assertIs<Outcome.Success<PortableVaultUpgradeProposal>>(repository.proposeUpgrade()).value
            val blocked = object : PasswordDatabaseStorage by storage {
                override fun replaceIfUnchanged(
                    username: String, expected: ByteArray, replacement: ByteArray, rotateBackup: Boolean,
                ): Boolean = false
            }
            val interrupted = JvmPortableVaultRepository(preferences, recovery, format, blocked, defaultContextFacade())
            assertIs<Outcome.Error>(interrupted.commitUpgrade(proposal))
            val pending = access()
            assertEquals(PortableVaultStatus.UpgradePending, pending.status)
            assertTrue(proposal.phrase == pending.recoveryPassword)
            assertEquals(password, pending.previousRecoveryPassword)
            val retry = assertIs<Outcome.Success<PortableVaultUpgradeProposal>>(repository.proposeUpgrade()).value
            assertTrue(proposal.phrase == retry.phrase)
            assertIs<Outcome.Success<Unit>>(repository.commitUpgrade(retry))
            assertEquals(pending.copy(status = PortableVaultStatus.Ready), access())
        } finally {
            session.destroy()
        }
    }

    private fun assertReadCancellation(call: suspend () -> Outcome<*>) = runTest {
        var returned: Outcome<*>? = null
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

    private fun assertReadFailure(call: suspend () -> Outcome<*>) = runTest {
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
