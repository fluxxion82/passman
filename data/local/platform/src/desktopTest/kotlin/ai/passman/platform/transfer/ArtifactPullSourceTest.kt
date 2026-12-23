package ai.passman.platform.transfer

import ai.passman.crypto.EnvelopeCodec
import ai.passman.crypto.HybridKem
import ai.passman.crypto.JvmCryptoService
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.DefaultScopeFacade
import ai.passman.domain.connectivity.PairingOwner
import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.repository.TrustedDevicesRepository
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.keystore.persistence.InMemoryKeystoreEventPersistence
import ai.passman.domain.password.persistence.InMemoryPasswordEventPersistence
import ai.passman.domain.pgp.persistence.InMemoryPgpEventPersistence
import ai.passman.domain.settings.model.LocalAddress
import ai.passman.domain.settings.persistence.InMemoryTransferEventPersistence
import ai.passman.domain.settings.repository.SyncSessionLease
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.crypto.JvmSha256Service
import ai.passman.platform.network.IpAddressProvider
import ai.passman.platform.repository.DataServerHandle
import ai.passman.platform.repository.FileTransferRepository
import ai.passman.platform.repository.PasswordEntryIdentity
import ai.passman.platform.repository.unarmedQrPairingSession
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.repo.Platform
import ai.passman.repo.crypto.HybridKeyManager
import ai.passman.repo.crypto.MlDsaKeyManager
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY
import ai.passman.repo.di.PUBLIC_ENCRYPTION_KEY
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import ai.passman.repo.tls.SyncTlsProvider
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.Key
import java.security.KeyPairGenerator
import java.util.zip.ZipFile
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assume.assumeTrue
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.dsl.module

class ArtifactPullSourceTest {
    private val root = Files.createTempDirectory("artifact-pull-source").toFile()
    private val platform = TestPlatform(root)
    private val crypto = JvmCryptoService()
    private val vaultCipher = PasswordVaultCipher(crypto)

    // Generating the local keys must leave keystore/<user> in the state under test.
    private val keys = TestPlatform(root.resolve("device-keys"))
    private val hybrid = HybridKeyManager(keys, crypto, Preferences, Devices)
    private val signer = MlDsaKeyManager(keys, crypto, Preferences, Devices)
    private lateinit var repo: FileTransferRepository

    @BeforeTest
    fun setUp() {
        startKoin {
            modules(
                module {
                    scope(named("sessionScope")) {
                        scoped<Key>(named(PRIVATE_DECRYPTION_KEY)) { localRsa.private }
                        scoped<Key>(named(PUBLIC_ENCRYPTION_KEY)) { localRsa.public }
                        scoped(named(VAULT_SESSION_HANDLE)) {
                            VaultSession().apply { bind(vaultCipher.createSession("test-password").sessionKey) }
                        }
                    }
                },
            )
        }
        repo = FileTransferRepository(
            platform = platform,
            coroutineScopeFacade = DefaultScopeFacade(Contexts),
            coroutinesContextFacade = Contexts,
            transferEventPersistence = InMemoryTransferEventPersistence(Contexts),
            passwordEventPersistence = InMemoryPasswordEventPersistence(Contexts),
            passwordDatabaseStorage = JvmPasswordDatabaseStorage(platform),
            pgpEventPersistence = InMemoryPgpEventPersistence(Contexts),
            keystoreEventPersistence = InMemoryKeystoreEventPersistence(Contexts),
            userPreferences = Preferences,
            ipAddressProvider = Loopback,
            syncTlsProvider = SyncTlsProvider(Preferences, Devices),
            hybridKeyManager = hybrid,
            mlDsaKeyManager = signer,
            vaultCipher = vaultCipher,
            entryIdentity = PasswordEntryIdentity(JvmSha256Service()),
            qrPairingSession = unarmedQrPairingSession(),
            dataPort = 0,
            pairingPort = 0,
            serverFactory = { NoServer },
        )
    }

    @AfterTest
    fun tearDown() {
        stopKoin()
        root.deleteRecursively()
    }

    @Test
    fun pgpUnreadableSourceFailsWithoutCredit() = unreadableSource(SyncOps.PGP)

    @Test
    fun keystoreUnreadableSourceFailsWithoutCredit() = unreadableSource(SyncOps.KEYSTORE)

    @Test
    fun pgpAbsentSourceReturnsNoContentAndCounts() = noContent(SyncOps.PGP, create = false)

    @Test
    fun keystoreAbsentSourceReturnsNoContentAndCounts() = noContent(SyncOps.KEYSTORE, create = false)

    @Test
    fun pgpEmptySourceReturnsNoContentAndCounts() = noContent(SyncOps.PGP, create = true)

    @Test
    fun keystoreEmptySourceReturnsNoContentAndCounts() = noContent(SyncOps.KEYSTORE, create = true)

    @Test
    fun pgpTempFileOnlyReturnsSealedEmptyZip() = excludedOnly(SyncOps.PGP, "ring.tmp")

    @Test
    fun keystoreIdentityOnlyReturnsSealedEmptyZip() = excludedOnly(SyncOps.KEYSTORE, "$USER.pfx")

    private fun unreadableSource(artifact: String) = withPush(artifact) { dir, lease ->
        val path = Files.createDirectories(dir.toPath())
        dir.resolve("key.asc").writeText("local key")
        assumeTrue("POSIX permissions required", Files.getFileStore(path).supportsFileAttributeView("posix"))
        val original = Files.getPosixFilePermissions(path)
        try {
            Files.setPosixFilePermissions(path, emptySet())
            assertTrue(dir.isDirectory, "the source must still be a directory")
            assumeTrue("requires a directory the current user cannot list", dir.listFiles() == null)

            val result = runCatching { pull(artifact) }
            val completed = lease.peerHandshakeComplete.value
            assertIs<IOException>(
                result.exceptionOrNull(),
                "an unlistable source must fail with its I/O error, not as busy (got $result, handshake complete = $completed)",
            )
            assertFalse(completed, "a failed pull must not complete the handshake")
        } finally {
            Files.setPosixFilePermissions(path, original)
        }
    }

    private fun noContent(artifact: String, create: Boolean) = withPush(artifact) { dir, lease ->
        assertFalse(dir.exists(), "the account directory must start absent")
        if (create) Files.createDirectories(dir.toPath())

        assertNull(pull(artifact), "an absent or empty source must return no content")
        assertTrue(lease.peerHandshakeComplete.value, "a no-content pull must complete the handshake")
    }

    private fun excludedOnly(artifact: String, name: String) = runBlocking<Unit> {
        val dir = source(artifact)
        Files.createDirectories(dir.toPath())
        dir.resolve(name).writeText("excluded")

        val response = assertNotNull(pull(artifact), "excluded files alone must still produce a sealed bundle")
        val zip = root.resolve("response.zip")
        zip.writeBytes(HybridKem.decrypt(response, peerHybrid.privateKey))
        // ZipInputStream alone also reports no entries for non-ZIP bytes.
        ZipFile(zip).use { assertEquals(0, it.size(), "the bundle must contain no entries") }
    }

    private fun source(artifact: String): File =
        root.resolve(if (artifact == SyncOps.PGP) "pgp/$USER" else "keystore/$USER")

    private suspend fun pull(artifact: String): ByteArray? {
        val wireKey = EnvelopeCodec.serializePublicKey(peerHybrid.publicKey)
        return when (artifact) {
            SyncOps.PGP -> repo.providePgpSyncPull(wireKey, SENDER_PIN)
            SyncOps.KEYSTORE -> repo.provideKeystoreSyncPull(wireKey, SENDER_PIN)
            else -> error("unexpected artifact $artifact")
        }
    }

    private fun withPush(artifact: String, block: suspend (File, SyncSessionLease) -> Unit) = runBlocking<Unit> {
        val lease = repo.startTransferServer(artifact, SENDER_FINGERPRINT)
        try {
            // A lease publishes pull credit only once the same peer has also pushed this artifact.
            val empty = DirectoryBundler.bundle(root.resolve("empty").apply { mkdirs() })
            val upload = EnvelopeCodec.encryptHybrid(empty, assertNotNull(hybrid.getKeyPair()).publicKey)
            repo.artifactUploadHandlers().getValue(artifact)(upload, artifact, SENDER_PIN)
            assertFalse(lease.peerHandshakeComplete.value, "a push alone must leave the handshake pending")
            block(source(artifact), lease)
        } finally {
            lease.release()
        }
    }

    private class TestPlatform(private val directory: File) : Platform() {
        override fun getLocalPath(): String = directory.absolutePath
    }

    private object NoServer : DataServerHandle {
        override suspend fun start() = Unit
        override suspend fun stop() = Unit
    }

    private object Preferences : UserPreferences {
        override suspend fun getUser(): AppUser = AppUser.LoggedIn(USER, Password("hash", "salt"))
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId(): String = "artifact-pull-source"
        override suspend fun clear() = Unit
    }

    private object Devices : TrustedDevicesRepository {
        private val peer = TrustedDevice("peer", SENDER_FINGERPRINT, "127.0.0.1")
        override fun observeAll(): Flow<List<TrustedDevice>> = emptyFlow()
        override suspend fun getAll() = listOf(peer)
        override suspend fun add(device: TrustedDevice, expectedOwner: PairingOwner) = true
        override suspend fun remove(name: String) = Unit
        override suspend fun getByHost(host: String) = peer.takeIf { it.lastHost == host }
        override suspend fun updateLastSync(name: String, host: String, timestampMs: Long) = Unit
        override suspend fun updateHost(name: String, host: String) = Unit
        override suspend fun updateAllowedOps(name: String, allowedOps: Set<String>) = Unit
        override suspend fun markSignedHybridPairingsForReverification() = Unit
    }

    private object Contexts : CoroutinesContextFacade {
        override val io = Dispatchers.Unconfined
        override val main = Dispatchers.Unconfined
        override val default = Dispatchers.Unconfined
        override val unconfined = Dispatchers.Unconfined
        override val errorHandler = Dispatchers.Unconfined
    }

    private object Loopback : IpAddressProvider {
        override suspend fun getLocalIpAddress() = "127.0.0.1"
        override suspend fun getLocalAddressCandidates(): List<LocalAddress> = emptyList()
    }

    private companion object {
        const val USER = "alice"
        const val SENDER_FINGERPRINT = "AA:BB:CC:DD"
        const val SENDER_PIN = "aabbccdd"
        val localRsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val peerHybrid = HybridKem.generateKeyPair()
    }
}
