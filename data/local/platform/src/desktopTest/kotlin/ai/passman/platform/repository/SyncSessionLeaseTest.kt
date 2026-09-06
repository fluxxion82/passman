package ai.passman.platform.repository

import ai.passman.crypto.CryptoKey
import ai.passman.crypto.JvmCryptoService
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.domain.base.CoroutineScopeFacade
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.PairingOwner
import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.repository.TrustedDevicesRepository
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.keystore.model.KeystoreEvent
import ai.passman.domain.keystore.persistence.KeystoreEventPersistence
import ai.passman.domain.password.model.PasswordEvent
import ai.passman.domain.password.persistence.PasswordEventPersistence
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.domain.settings.model.LocalAddress
import ai.passman.domain.settings.model.TransferEvent
import ai.passman.domain.settings.persistence.TransferEventPersistence
import ai.passman.domain.settings.repository.SyncSessionLease
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.crypto.JvmSha256Service
import ai.passman.platform.network.IpAddressProvider
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.transfer.ArtifactSyncClient
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.platform.transfer.SyncArtifact
import ai.passman.repo.Platform
import ai.passman.repo.crypto.HybridKeyManager
import ai.passman.repo.crypto.MlDsaKeyManager
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY_HANDLE
import ai.passman.repo.di.PUBLIC_ENCRYPTION_KEY
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import ai.passman.repo.tls.SyncTlsProvider
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.Files
import java.security.Key
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.coroutines.CoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.runBlocking
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.dsl.module
import org.koin.mp.KoinPlatform

// Two real devices on the loopback: real identities, real vaults, real mutual TLS, real
// envelopes. #12 needs two leases on one running server and a peer that really pushes and pulls.
class SyncSessionLeaseTest {

    private lateinit var alice: Peer
    private lateinit var bob: Peer
    private val leases = CopyOnWriteArrayList<SyncSessionLease>()

    @BeforeTest
    fun setUp() {
        // One scope definition, two identities: the scope id carries the device.
        startKoin {
            modules(
                module {
                    scope(named("sessionScope")) {
                        scoped<Key>(named(PRIVATE_DECRYPTION_KEY)) { rsaFor(id).private }
                        scoped<Key>(named(PUBLIC_ENCRYPTION_KEY)) { rsaFor(id).public }
                        scoped(named(PRIVATE_DECRYPTION_KEY_HANDLE)) { CryptoKey(rsaFor(id).private) }
                        scoped(named(VAULT_SESSION_HANDLE)) { VaultSession() }
                    }
                },
            )
        }
        alice = Peer(ALICE, aliceRsa, bobRsa)
        bob = Peer(BOB, bobRsa, aliceRsa)
    }

    @AfterTest
    fun tearDown() {
        runBlocking { leases.forEach { runCatching { it.release() } } }
        leases.clear()
        stopKoin()
        alice.root.deleteRecursively()
        bob.root.deleteRecursively()
    }

    // The reported bug end to end: only the passwords lease may see Alice's handshake, the PGP
    // lease must keep the shared server up, and the port must come back with the last release.
    @Test
    fun aCompletedPasswordsHandshakeReleasesOnlyThePasswordsLease() = runBlocking {
        val passwords = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)
        val pgp = bob.lease(SyncOps.PGP, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, VAULT_A, bob))
        val pulled = alice.pull(SyncArtifact.Passwords, bob)

        assertIs<Outcome.Success<ByteArray>>(pulled)
        assertContentEquals(VAULT_B, pulled.value, "the pull must carry Bob's real vault")
        assertTrue(passwords.peerHandshakeComplete.value, "Alice pushed and pulled passwords")
        assertFalse(pgp.peerHandshakeComplete.value, "a PGP session must not inherit it")

        // The join path: a session that takes its lease while the server is already up starts with
        // its own handshake, never the one this server has already seen.
        val joining = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)
        assertFalse(joining.peerHandshakeComplete.value, "a joining session inherits nothing")

        passwords.release()
        joining.release()
        Socket("127.0.0.1", bob.port).use {
            assertTrue(it.isConnected, "the PGP lease still needs this server")
        }

        pgp.release()
        assertTrue(awaitPortFree(bob.port), "the last release must free the port")
    }

    /** The other half of a bilateral session: both devices hold a lease and both complete. */
    @Test
    fun bothDevicesCompleteTheirOwnLeaseInOneBilateralSession() = runBlocking {
        val onAlice = alice.lease(SyncOps.PASSWORDS, bob.fingerprint)
        val onBob = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, VAULT_A, bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))
        assertIs<Outcome.Success<Unit>>(bob.push(SyncArtifact.Passwords, VAULT_B, alice))
        assertIs<Outcome.Success<ByteArray>>(bob.pull(SyncArtifact.Passwords, alice))

        assertTrue(onAlice.peerHandshakeComplete.value)
        assertTrue(onBob.peerHandshakeComplete.value)
    }

    // A lease naming no peer is credited by nothing: an early release is the one failure that
    // stops a live server, and only SyncOps.RECEIVE - which no route matches - takes one.
    @Test
    fun aLeaseWithNoNamedPeerIsNeverCompleted() = runBlocking {
        val unnamed = bob.lease(SyncOps.PASSWORDS, peerFingerprint = "")

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, VAULT_A, bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))

        assertFalse(
            unnamed.peerHandshakeComplete.value,
            "a paired sender must not complete a lease that named nobody",
        )
    }

    // Alice is the only peer either device has, so this lease names a pin no traffic can carry.
    @Test
    fun trafficFromAnotherPeerDoesNotCompleteThisLease() = runBlocking {
        val elsewhere = bob.lease(SyncOps.PASSWORDS, peerFingerprint = STRANGER_FINGERPRINT)

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, VAULT_A, bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))

        assertFalse(elsewhere.peerHandshakeComplete.value, "another peer's handshake is not ours")
    }

    /** PGP travels the same server: its route is registered under the same constant the client dials. */
    @Test
    fun thePgpRouteCreditsThePgpLeaseAndNotThePasswordsOne() = runBlocking {
        val pgp = bob.lease(SyncOps.PGP, alice.fingerprint)
        val passwords = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.PgpKeys, alice.pgpBundle(), bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.PgpKeys, bob))

        assertTrue(pgp.peerHandshakeComplete.value)
        assertFalse(passwords.peerHandshakeComplete.value)
    }

    // Registered routes, authorizable ops and dialled kinds are one set of names — read off the
    // handler maps the server is built from, so a dropped route fails here, not at a peer's sync.
    @Test
    fun theRegisteredRoutesAreExactlyTheArtifactsADeviceCanBeAuthorizedFor() {
        assertEquals(SyncOps.ALL, bob.syncPullRoutes(), "every authorizable op needs a pull route")
        assertEquals(
            SyncOps.ALL,
            bob.uploadRoutes() + SyncArtifact.Passwords.kind,
            "passwords ride k2k's default upload route; the other two need one of their own",
        )
        assertEquals(
            bob.syncPullRoutes(),
            setOf(SyncArtifact.Passwords.kind, SyncArtifact.PgpKeys.kind, SyncArtifact.Keystore.kind),
            "and the client dials exactly those",
        )
    }

    /** The keystore route end to end, with its own exclusions applied on both sides. */
    @Test
    fun theKeystoreRouteCreditsTheKeystoreLeaseAndNotThePasswordsOne() = runBlocking {
        val keystore = bob.lease(SyncOps.KEYSTORE, alice.fingerprint)
        val passwords = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Keystore, alice.keystoreBundle(), bob))
        val pulled = alice.pull(SyncArtifact.Keystore, bob)

        assertIs<Outcome.Success<ByteArray>>(pulled)
        assertTrue(pulled.value.isNotEmpty(), "the pull must carry Bob's keystore bundle")
        assertTrue(keystore.peerHandshakeComplete.value)
        assertFalse(passwords.peerHandshakeComplete.value, "a passwords session must not inherit it")
    }

    // ------------------------------------------------------------------ fixture

    private inner class Peer(private val user: String, rsa: KeyPair, peerRsa: KeyPair) {
        val root: File = Files.createTempDirectory("lease-$user").toFile()
        val fingerprint: String = fingerprintOf(rsa.public.encoded)

        @Volatile
        var port: Int = 0
            private set

        private val platform = object : Platform() {
            override fun getLocalPath(): String = root.absolutePath
        }
        private val preferences = TestPreferences(user)
        private val crypto = JvmCryptoService()
        private val vaultCipher = PasswordVaultCipher(crypto)
        private val storage = JvmPasswordDatabaseStorage(platform)
        private val devices = SingleTrustedDevice(
            TrustedDevice(
                name = "peer of $user",
                fingerprint = fingerprintOf(peerRsa.public.encoded),
                lastHost = "127.0.0.1",
            ),
        )
        private val syncTls = SyncTlsProvider(preferences, devices)
        private val hybrid = HybridKeyManager(platform, crypto, preferences, devices)
        private val mlDsa = MlDsaKeyManager(platform, crypto, preferences, devices)
        private val client = ArtifactSyncClient(syncTls, hybrid, mlDsa)

        private val repository = FileTransferRepository(
            platform = platform,
            coroutineScopeFacade = ImmediateScope(),
            coroutinesContextFacade = RealContexts,
            transferEventPersistence = NoopTransferEvents,
            passwordEventPersistence = NoopPasswordEvents,
            passwordDatabaseStorage = storage,
            pgpEventPersistence = NoopPgpEvents,
            keystoreEventPersistence = NoopKeystoreEvents,
            userPreferences = preferences,
            ipAddressProvider = LoopbackIp,
            syncTlsProvider = syncTls,
            hybridKeyManager = hybrid,
            mlDsaKeyManager = mlDsa,
            vaultCipher = vaultCipher,
            entryIdentity = PasswordEntryIdentity(JvmSha256Service()),
            qrPairingSession = unarmedQrPairingSession(),
            dataPort = 0,
            serverFactory = { engine ->
                object : DataServerHandle {
                    private val delegate = KtorDataServerHandle(engine)
                    override suspend fun start() {
                        delegate.start()
                        port = engine.boundPort()
                    }

                    override suspend fun stop() = delegate.stop()
                }
            },
        )

        init {
            runBlocking {
                sessionScope().get<VaultSession>(named(VAULT_SESSION_HANDLE))
                    .bind(vaultCipher.createSession("$user-password").sessionKey)
                storage.write(user, vaultCipher.encryptVault(vaultOf(user), sessionKey()))
                File(root, "pgp/$user").apply { mkdirs() }
                    .resolve("key.asc").writeText("$user public key")
                File(root, "keystore/$user").apply { mkdirs() }
                    .resolve("shared.key").writeText("$user keystore entry")
            }
        }

        /** Takes a lease, starting this device's server on its first one. */
        suspend fun lease(artifact: String, peerFingerprint: String): SyncSessionLease =
            repository.startTransferServer(artifact, peerFingerprint).also { leases += it }

        suspend fun push(artifact: SyncArtifact, payload: ByteArray, to: Peer): Outcome<Unit> =
            client.push(artifact, payload, "vault-$user", devices.single(), to.port)

        suspend fun pull(artifact: SyncArtifact, from: Peer): Outcome<ByteArray> =
            client.pull(artifact, devices.single(), from.port)

        fun pgpBundle(): ByteArray = DirectoryBundler.bundle(File(root, "pgp/$user"))

        fun keystoreBundle(): ByteArray = DirectoryBundler.bundle(File(root, "keystore/$user"))

        fun syncPullRoutes(): Set<String> = repository.syncPullHandlers().keys

        fun uploadRoutes(): Set<String> = repository.artifactUploadHandlers().keys

        private suspend fun sessionScope() = KoinPlatform.getKoin()
            .getOrCreateScope("session-${preferences.getSessionId()}", named("sessionScope"))

        private suspend fun sessionKey(): VaultSessionKey =
            sessionScope().get<VaultSession>(named(VAULT_SESSION_HANDLE)).require()
    }

    private fun awaitPortFree(port: Int, timeoutMs: Long = 5_000): Boolean {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000
        while (System.nanoTime() < deadline) {
            val refused = runCatching {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 250) }
            }.isFailure
            if (refused) return true
            Thread.sleep(25)
        }
        return false
    }

    private class TestPreferences(private val user: String) : UserPreferences {
        override suspend fun getUser(): AppUser = AppUser.LoggedIn(user, Password("hash", "salt"))
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId(): String = user
        override suspend fun clear() = Unit
    }

    private class SingleTrustedDevice(private val device: TrustedDevice) : TrustedDevicesRepository {
        fun single(): TrustedDevice = device
        override fun observeAll(): Flow<List<TrustedDevice>> = emptyFlow()
        override suspend fun getAll(): List<TrustedDevice> = listOf(device)
        override suspend fun add(device: TrustedDevice, expectedOwner: PairingOwner) = true
        override suspend fun remove(name: String) = Unit
        override suspend fun getByHost(host: String): TrustedDevice? = device.takeIf { it.lastHost == host }
        override suspend fun updateLastSync(name: String, host: String, timestampMs: Long) = Unit
        override suspend fun updateHost(name: String, host: String) = Unit
        override suspend fun updateAllowedOps(name: String, allowedOps: Set<String>) = Unit
        override suspend fun markSignedHybridPairingsForReverification() = Unit
    }

    // Per device, never shared: startTransferServer cancels and replaces transferScope, so one
    // instance would let Bob's start cancel Alice's notification scope out from under her.
    private class ImmediateScope : CoroutineScopeFacade {
        override val globalScope = CoroutineScope(Dispatchers.Unconfined + SupervisorJob())
        override var transferScope = CoroutineScope(Dispatchers.Unconfined + SupervisorJob())
    }

    private object RealContexts : CoroutinesContextFacade {
        override val io: CoroutineContext = Dispatchers.IO
        override val main: CoroutineContext = Dispatchers.Default
        override val default: CoroutineContext = Dispatchers.Default
        override val unconfined: CoroutineContext = Dispatchers.Unconfined
        override val errorHandler: CoroutineContext = Dispatchers.Default
    }

    private object NoopTransferEvents : TransferEventPersistence {
        override fun events(): Flow<TransferEvent> = emptyFlow()
        override suspend fun update(event: TransferEvent) = Unit
    }

    private object NoopPasswordEvents : PasswordEventPersistence {
        override fun events(): Flow<PasswordEvent> = emptyFlow()
        override suspend fun update(event: PasswordEvent) = Unit
    }

    private object NoopPgpEvents : PgpEventPersistence {
        override fun events(): Flow<PgpEvent> = emptyFlow()
        override suspend fun update(event: PgpEvent) = Unit
    }

    private object NoopKeystoreEvents : KeystoreEventPersistence {
        override fun events(): Flow<KeystoreEvent> = emptyFlow()
        override suspend fun update(event: KeystoreEvent) = Unit
    }

    private object LoopbackIp : IpAddressProvider {
        override suspend fun getLocalIpAddress(): String = "127.0.0.1"
        override suspend fun getLocalAddressCandidates(): List<LocalAddress> = emptyList()
    }

    private companion object {
        const val ALICE = "alice"
        const val BOB = "bob"

        val aliceRsa: KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val bobRsa: KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

        val VAULT_A: ByteArray = vaultOf(ALICE)
        val VAULT_B: ByteArray = vaultOf(BOB)

        /** A device neither peer has ever seen, so no inbound call can carry its pin. */
        const val STRANGER_FINGERPRINT = "AA:BB:CC:DD"

        fun vaultOf(user: String): ByteArray = """{"$user":"vault"}""".encodeToByteArray()

        fun rsaFor(scopeId: String): KeyPair = if (scopeId.endsWith(ALICE)) aliceRsa else bobRsa

        fun fingerprintOf(publicKeyBytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
            .digest(publicKeyBytes)
            .joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
    }
}
