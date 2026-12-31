package ai.passman.platform.recovery

import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.defaultContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.settings.exception.PortableVaultFailure
import ai.passman.domain.settings.model.ClipboardExpiry
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.PortableVaultStatus
import ai.passman.domain.settings.model.PortableVaultUpgradeProposal
import ai.passman.domain.settings.repository.ClipboardPreferences
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.platform.service.ClipToken
import ai.passman.platform.service.DesktopSettingsService
import ai.passman.platform.service.ExpiringClipboard
import ai.passman.platform.service.SystemClipboard
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.vault.CmsKekVaultCodec
import ai.passman.platform.vault.JvmPortableCmsVaultFormat
import ai.passman.platform.vault.LegacyVaultWriter
import ai.passman.platform.vault.VaultKind
import ai.passman.platform.vault.openLegacyVault
import ai.passman.repo.Platform
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import java.nio.file.Files
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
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
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asContextElement
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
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
    fun aRecordSealedOnAnotherDeviceGivesRecoveryAdviceInSettings() = runTest {
        preferences.user.complete(AppUser.LoggedIn("work", Password("h", "s")))
        val cipher = PasswordVaultCipher()
        val peer = cipher.createSession("peer").sessionKey
        session.bind(cipher.createSession("local").sessionKey)
        try {
            val live = format.seal("work", "[]".encodeToByteArray(), peer)
            storage.create("work", live)
            val error = assertIs<Outcome.Error>(repository.getAccess())
            assertEquals(
                "The recovery record cannot be opened on this device. Keep the files and restore them from a backup. " +
                    "Your saved recovery phrase or password can still open a copy of the vault file. " +
                    "A vault last saved by 1.0.7 or older also needs its P12 file.",
                error.message,
            )
            assertContentEquals(live, storage.read("work"))
        } finally {
            session.destroy()
            peer.destroy()
        }
    }

    @Test
    fun missingRecordExplainsHowToOpenEachPortableFormatOffline() = runTest {
        preferences.user.complete(AppUser.LoggedIn("work", Password("h", "s")))
        val cipher = PasswordVaultCipher()
        val key = cipher.createSession("login").sessionKey
        try {
            session.bind(key)
            val plain = "[]".encodeToByteArray()
            val writer = LegacyVaultWriter(root, "work")
            val password = writer.install(1, key)
            val rsa = writer.seal(plain)
            val current = format.seal("work", plain, key)
            assertTrue(writer.record.delete())
            for (vault in listOf(rsa, current)) {
                storage.write("work", vault)
                val error = assertIs<Outcome.Error>(repository.getAccess())
                val advice = "The recovery record of this vault is missing. Your saved recovery phrase or password can still open a copy of the vault file."
                val opened = if (vault === rsa) {
                    assertEquals("$advice For this vault, you also need its P12 file.", error.message)
                    val store = KeyStore.getInstance("PKCS12", BouncyCastleRegistry.provider)
                    val chars = password.toCharArray()
                    try {
                        writer.p12.inputStream().use { store.load(it, chars) }
                        val material = JvmPortableVaultRecovery.RecoveryKeyMaterial(
                            password,
                            store.getKey("passmanRecovery", chars) as PrivateKey,
                            store.getCertificate("passmanRecovery") as X509Certificate,
                        )
                        openLegacyVault(vault, material)
                    } finally {
                        chars.fill(0.toChar())
                    }
                } else {
                    assertEquals(advice, error.message)
                    assertIs<CmsKekVaultCodec.Opened>(CmsKekVaultCodec.open(vault, listOf(password))).plaintext
                }
                try {
                    assertContentEquals(plain, opened)
                } finally {
                    opened.fill(0)
                }
                assertFalse(writer.record.exists())
                assertContentEquals(vault, storage.read("work"))
            }
            storage.write("work", cipher.encryptVault(plain, key))
            assertEquals("Open your password list first", assertIs<Outcome.Error>(repository.getAccess()).message)
        } finally {
            session.destroy()
        }
    }

    @Test
    fun `access proposal and confirmation use the io context for recovery files and vault locks`() = runTest {
        preferences.user.complete(AppUser.LoggedIn("work", Password("h", "s")))
        val key = PasswordVaultCipher().createSession("login").sessionKey
        try {
            session.bind(key)
            val writer = LegacyVaultWriter(root, "work")
            writer.install(1, key)
            storage.create("work", writer.seal("[]".encodeToByteArray()))
            val inIo = ThreadLocal<Boolean>()
            val contexts = object : CoroutinesContextFacade by defaultContextFacade() {
                override val io = defaultContextFacade().io + inIo.asContextElement(true)
            }
            val checked = object : Platform() {
                override fun getLocalPath(): String {
                    check(inIo.get() == true)
                    return root.absolutePath
                }
            }
            val files = object : PasswordDatabaseStorage by storage {
                override fun <T> withExclusiveLock(block: () -> T): T? {
                    check(inIo.get() == true)
                    return storage.withExclusiveLock(block)
                }
            }
            val records = JvmPortableVaultRecovery(checked, JvmSecureRandomService())
            val repo = JvmPortableVaultRepository(preferences, records, JvmPortableCmsVaultFormat(records), files, contexts)
            assertIs<Outcome.Success<PortableVaultAccess>>(repo.getAccess())
            val saved = assertIs<Outcome.Success<PortableVaultUpgradeProposal>>(repo.proposeUpgrade()).value
            assertIs<Outcome.Success<Unit>>(repo.commitUpgrade(saved))
        } finally {
            session.destroy()
        }
    }

    @Test
    fun `commitUpgrade propagates cancellation while reading the user`() =
        assertReadCancellation { repository.commitUpgrade(object : PortableVaultUpgradeProposal("work", "unused") {}) }

    @Test
    fun `commitUpgrade maps a user read exception to PortableVaultFailure`() =
        assertReadFailure { repository.commitUpgrade(object : PortableVaultUpgradeProposal("work", "unused") {}) }

    private suspend fun access(): PortableVaultAccess =
        assertIs<Outcome.Success<PortableVaultAccess>>(repository.getAccess()).value

    @Test
    fun `truncated portable vaults are unreadable while a suite five import still needs conversion`() = runTest {
        preferences.user.complete(AppUser.LoggedIn("work", Password("h", "s")))
        val cipher = PasswordVaultCipher()
        val key = cipher.createSession("login").sessionKey
        try {
            session.bind(key)
            val writer = LegacyVaultWriter(root, "work")
            writer.install(1, key)
            val plain = "[]".encodeToByteArray()
            val rsa = writer.seal(plain)
            val current = format.seal("work", plain, key)
            for (vault in listOf(current, rsa)) {
                val truncated = vault.copyOf(vault.size / 2)
                assertEquals(VaultKind.NotPortable, format.kind(truncated))
                storage.write("work", truncated)
                assertEquals(PortableVaultStatus.Unreadable, access().status)
                assertContentEquals(truncated, storage.read("work"))
            }
            storage.write("work", cipher.encryptVault(plain, key))
            assertEquals(PortableVaultStatus.NotConverted, access().status)
        } finally {
            session.destroy()
        }
    }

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
            assertEquals("work", abandoned.username)
            assertTrue(abandoned.isNew)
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

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun `copying a proposal expires without changing the converted vault or its record`() = runTest {
        preferences.user.complete(AppUser.LoggedIn("work", Password("h", "s")))
        val key = PasswordVaultCipher().createSession("login").sessionKey
        try {
            session.bind(key)
            val writer = LegacyVaultWriter(root, "work")
            writer.install(1, key)
            storage.create("work", writer.seal("[]".encodeToByteArray()))
            val proposal = assertIs<Outcome.Success<PortableVaultUpgradeProposal>>(repository.proposeUpgrade()).value
            val vault = storage.read("work")
            val record = writer.record.readBytes()
            var clip: String? = null
            val system = object : SystemClipboard {
                override fun write(text: String): ClipToken {
                    clip = text
                    return object : ClipToken {
                        override fun stillOurs() = true
                    }
                }

                override fun clear() {
                    clip = null
                }
            }
            val expiry = object : ClipboardPreferences {
                override suspend fun getExpiry() = ClipboardExpiry.Default
                override suspend fun setExpiry(expiry: ClipboardExpiry) = error("unexpected preference change")
            }
            val copy = CopyToClipboard(DesktopSettingsService(ExpiringClipboard(system, expiry, backgroundScope), platform))
            copy(proposal.phrase)
            assertTrue(clip == proposal.phrase)
            advanceTimeBy(ClipboardExpiry.Default.duration)
            runCurrent()
            assertTrue(clip == null)
            assertContentEquals(vault, storage.read("work"))
            assertContentEquals(record, writer.record.readBytes())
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
            assertFalse(retry.isNew)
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
