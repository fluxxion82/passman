package ai.passman.platform.repository

import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.platform.crypto.JvmSha256Service
import ai.passman.platform.recovery.JvmPortableVaultRecovery
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.transfer.PasswordTransferService
import ai.passman.platform.vault.JvmPortableCmsVaultFormat
import ai.passman.repo.Platform
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import java.nio.file.Files
import kotlin.coroutines.CoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.dsl.module

class EmptyVaultPullTest {
    private val root = Files.createTempDirectory("empty-vault-pull").toFile()
    private val platform = object : Platform() {
        override fun getLocalPath(): String = root.absolutePath
    }
    private val storage = JvmPasswordDatabaseStorage(platform)
    private val recovery = JvmPortableVaultRecovery(platform, JvmSecureRandomService())
    private val format = JvmPortableCmsVaultFormat(recovery)
    private val vaultCipher = PasswordVaultCipher()
    private val sessionKey = vaultCipher.createSession("emerald orchard midnight").sessionKey
    private val identity = PasswordEntryIdentity(JvmSha256Service())
    private val user = "erin"
    private val host = "peer-host"
    private val peer = peerDevice(host)

    // Omit uuid so both rows derive the same identity on first read.
    private val twins = """
        [
          {"id":"1","entryName":"mail","username":"erin","password":"first","website":"","notes":"","dateCreated":100},
          {"id":"2","entryName":"mail","username":"erin","password":"second","website":"","notes":"","dateCreated":200}
        ]
    """.trimIndent().encodeToByteArray()
    private val populated = """
        [{"id":"1","entryName":"bank","username":"erin","password":"peer","website":"","notes":"","dateCreated":300}]
    """.trimIndent().encodeToByteArray()
    private val emptyListBytes = "[]".encodeToByteArray()

    @BeforeTest
    fun setUp() {
        val session = VaultSession().also { it.bind(sessionKey) }
        startKoin {
            modules(
                module {
                    scope(named("sessionScope")) {
                        scoped(named(VAULT_SESSION_HANDLE)) { session }
                    }
                },
            )
        }
    }

    @AfterTest
    fun tearDown() {
        stopKoin()
        sessionKey.destroy()
        root.deleteRecursively()
    }

    @Test
    fun `pulling an empty list preserves both local rows sharing a legacy identity`() = runBlocking<Unit> {
        val before = sealVault(twins)
        val repository = repository(FakeTransfer(emptyListBytes))

        val outcome = repository.pullPasswordDatabase(peer)

        assertIs<Outcome.Success<Unit>>(outcome, "an empty peer list must succeed")
        assertContentEquals(before, storage.read(user), "an empty list must leave the two-row ciphertext intact")
        assertTwins(repository.getPasswordEntries())
    }

    @Test
    fun `pulling an empty list preserves the signup vault ciphertext`() = runBlocking<Unit> {
        val before = sealVault(ByteArray(0))
        val repository = repository(FakeTransfer(emptyListBytes))

        val outcome = repository.pullPasswordDatabase(peer)

        assertIs<Outcome.Success<Unit>>(outcome, "an empty peer list must succeed after signup")
        assertContentEquals(before, storage.read(user), "the zero-byte signup plaintext must not be resealed as []")
    }

    @Test
    fun `pulling zero bytes preserves both the signup vault and rows sharing an identity`() = runBlocking<Unit> {
        val repository = repository(FakeTransfer(ByteArray(0)))
        val signup = sealVault(ByteArray(0))
        assertIs<Outcome.Success<Unit>>(repository.pullPasswordDatabase(peer), "zero bytes must succeed after signup")
        assertContentEquals(signup, storage.read(user), "zero bytes must preserve the signup ciphertext")

        val before = sealVault(twins)
        assertIs<Outcome.Success<Unit>>(repository.pullPasswordDatabase(peer), "zero bytes must succeed with rows")
        assertContentEquals(before, storage.read(user), "zero bytes must preserve the two-row ciphertext")
        assertTwins(repository.getPasswordEntries())
    }

    @Test
    fun `push and transfer after an empty list pull preserve both rows on an older peer`() = runBlocking<Unit> {
        val existing = identity.stabilize(VaultJson.decodeFromString<List<PasswordEntry>>(twins.decodeToString()))
        assertTwins(existing)
        assertEquals(
            listOf("second"),
            pullOn106(existing, emptyListBytes).map { it.password },
            "the 1.0.6 reader must demonstrate the loss of the first row on []",
        )

        sealVault(ByteArray(0))
        val transfer = FakeTransfer(emptyListBytes)
        val repository = repository(transfer)
        assertIs<Outcome.Success<Unit>>(repository.pullPasswordDatabase(peer), "the empty list pull must succeed")
        assertIs<Outcome.Success<Unit>>(repository.pushPasswordDatabase(peer), "push must succeed after the pull")
        assertIs<Outcome.Success<Unit>>(repository.transferPasswordDatabase(host), "transfer must succeed after pull")

        val pushed = assertNotNull(transfer.pushes.singleOrNull(), "push must hand the device one payload")
        val sent = assertNotNull(transfer.transfers.singleOrNull(), "transfer must hand the host one payload")
        val afterPush = pullOn106(existing, pushed)
        val afterTransfer = pullOn106(existing, sent)
        assertContentEquals(ByteArray(0), pushed, "push must send the original zero bytes to the paired device")
        assertContentEquals(ByteArray(0), sent, "transfer must send the original zero bytes to the host")
        assertEquals(existing, afterPush, "a push must leave both rows on the 1.0.6 peer")
        assertEquals(existing, afterTransfer, "a transfer must leave both rows on the 1.0.6 peer")
    }

    @Test
    fun `an empty file and ciphertext that cannot open both block writes and sends`() = runBlocking<Unit> {
        // Give the local profile its own key before attempting to open the other profile's vault.
        format.seal(user, ByteArray(0), sessionKey)
        val foreign = format.seal("other", populated, sessionKey)
        for ((reason, bytes) in listOf("empty file" to ByteArray(0), "another profile's CMS" to foreign)) {
            storage.create(user, bytes)
            val before = storage.read(user)
            val transfer = FakeTransfer(populated)
            val repository = repository(transfer)

            assertEquals(emptyList(), repository.getPasswordEntries(), "a read must show no rows for $reason")
            assertContentEquals(before, storage.read(user), "a read must preserve $reason")
            assertIs<Outcome.Error>(repository.pullPasswordDatabase(peer), "a populated pull must fail for $reason")
            assertContentEquals(before, storage.read(user), "a populated pull must preserve $reason")
            assertIs<Outcome.Error>(
                repository(FakeTransfer(emptyListBytes)).pullPasswordDatabase(peer),
                "an empty list must not report success over $reason",
            )
            assertContentEquals(before, storage.read(user), "an empty list pull must preserve $reason")
            // Zero bytes can also mean the peer had no vault to send, so they never touch the local one.
            assertIs<Outcome.Success<Unit>>(
                repository(FakeTransfer(ByteArray(0))).pullPasswordDatabase(peer),
                "a peer with nothing to send must stay a no-op over $reason",
            )
            assertContentEquals(before, storage.read(user), "a zero-byte pull must preserve $reason")
            assertIs<Outcome.Error>(repository.pushPasswordDatabase(peer), "push must fail for $reason")
            assertIs<Outcome.Error>(repository.transferPasswordDatabase(host), "transfer must fail for $reason")
            assertTrue(transfer.pushes.isEmpty(), "no device payload may be sent for $reason")
            assertTrue(transfer.transfers.isEmpty(), "no host payload may be sent for $reason")
            assertContentEquals(before, storage.read(user), "failed sends must preserve $reason")
        }
    }

    @Test
    fun `a populated pull lands in a zero-byte signup vault`() = runBlocking<Unit> {
        sealVault(ByteArray(0))
        val repository = repository(FakeTransfer(populated))

        val outcome = repository.pullPasswordDatabase(peer)

        assertIs<Outcome.Success<Unit>>(outcome, "a populated pull must succeed after signup")
        val row = assertNotNull(repository.getPasswordEntries().singleOrNull(), "the peer row must be readable")
        assertEquals("bank", row.entryName, "the saved row must have the peer's name")
        assertEquals("peer", row.password, "the saved row must have the peer's password")
    }

    @Test
    fun `a pull containing only a tombstone removes the live local entry`() = runBlocking<Unit> {
        sealVault(populated)
        val now = Clock.System.now().toEpochMilliseconds()
        val peerBytes = """
            [{"id":"0","entryName":"bank","username":"erin","password":"peer","website":"","notes":"",
              "dateCreated":300,"activity":[{"at":$now,"kind":"deleted"}]}]
        """.trimIndent().encodeToByteArray()
        val repository = repository(FakeTransfer(peerBytes))
        assertEquals(listOf("bank"), repository.getPasswordEntries().map { it.entryName }, "bank must start live")

        val outcome = repository.pullPasswordDatabase(peer)

        assertIs<Outcome.Success<Unit>>(outcome, "a tombstone-only pull must succeed")
        assertEquals(emptyList(), repository.getPasswordEntries(), "the peer deletion must hide the local login")
        val plaintext = format.open(user, storage.read(user), sessionKey)
        val stored = VaultJson.decodeFromString<List<PasswordEntry>>(plaintext.decodeToString())
        assertEquals(now, stored.singleOrNull()?.deletedAt, "the vault must retain the peer's deletion")
    }

    @Test
    fun `a peer object instead of an entry list fails without rewriting the vault`() = runBlocking<Unit> {
        val before = sealVault(twins)
        val repository = repository(FakeTransfer("""{"entries":[]}""".encodeToByteArray()))

        val outcome = repository.pullPasswordDatabase(peer)

        assertIs<Outcome.Error>(outcome, "a JSON object must fail entry list decoding")
        assertContentEquals(before, storage.read(user), "invalid peer data must leave the local ciphertext intact")
    }

    // Keep the 1.0.6 empty check and merge independent of the current pull decoder.
    private fun pullOn106(existing: List<PasswordEntry>, bytes: ByteArray): List<PasswordEntry> {
        if (bytes.isEmpty()) return existing
        val incoming = VaultJson.decodeFromString<List<PasswordEntry>>(bytes.decodeToString())
        val byUuid = identity.stabilize(existing).associateBy { it.uuid }.toMutableMap()
        for (entry in identity.stabilize(incoming)) {
            val current = byUuid[entry.uuid]
            byUuid[entry.uuid] = if (current == null) entry else mergeEntry(current, entry)
        }
        return byUuid.values.toList()
            .withoutExpiredTombstones(Clock.System.now().toEpochMilliseconds())
            .sortedBy { it.entryName.lowercase() }
            .withDisplayOrdinals()
    }

    private fun assertTwins(rows: List<PasswordEntry>) {
        assertEquals(listOf("first", "second"), rows.map { it.password }, "both distinct passwords must survive")
        val uuid = identity.legacyUuid("mail", user)
        assertEquals(listOf(uuid, uuid), rows.map { it.uuid }, "both logins must share the derived identity")
    }

    private fun sealVault(plaintext: ByteArray): ByteArray {
        storage.create(user, format.seal(user, plaintext, sessionKey))
        return storage.read(user)
    }

    private fun repository(transfer: PasswordTransferService) = LocalPasswordRepository(
        userPreferences = FakePreferences(user),
        coroutinesContextFacade = UnconfinedFacade,
        vaultCipher = vaultCipher,
        storage = storage,
        transferService = transfer,
        entryIdentity = identity,
        portableVaultFormat = format,
    )

    private class FakeTransfer(private val pullBytes: ByteArray) : PasswordTransferService {
        val pushes = mutableListOf<ByteArray>()
        val transfers = mutableListOf<ByteArray>()

        override suspend fun transferDatabaseBytes(
            decryptedDatabaseBytes: ByteArray,
            fileName: String,
            hostName: String,
            port: Int,
        ): Outcome<Unit> {
            transfers.add(decryptedDatabaseBytes.copyOf())
            return Outcome.Success(Unit)
        }

        override suspend fun transferDatabaseBytes(
            decryptedDatabaseBytes: ByteArray,
            fileName: String,
            device: TrustedDevice,
            port: Int,
        ): Outcome<Unit> {
            pushes.add(decryptedDatabaseBytes.copyOf())
            return Outcome.Success(Unit)
        }

        override suspend fun pullDatabase(device: TrustedDevice, port: Int) = Outcome.Success(pullBytes.copyOf())
    }

    private class FakePreferences(private val username: String) : UserPreferences {
        override suspend fun getUser(): AppUser = AppUser.LoggedIn(username, Password("h", "s"))
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId(): String = "empty-vault-pull-test"
        override suspend fun clear() = Unit
    }

    private object UnconfinedFacade : CoroutinesContextFacade {
        override val io: CoroutineContext = Dispatchers.Unconfined
        override val main: CoroutineContext = Dispatchers.Unconfined
        override val default: CoroutineContext = Dispatchers.Unconfined
        override val unconfined: CoroutineContext = Dispatchers.Unconfined
        override val errorHandler: CoroutineContext = Dispatchers.Unconfined
    }
}
