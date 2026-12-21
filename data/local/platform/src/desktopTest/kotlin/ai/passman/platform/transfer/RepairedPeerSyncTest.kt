package ai.passman.platform.transfer

import ai.passman.crypto.CryptoKey
import ai.passman.crypto.JvmCryptoService
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.domain.base.CoroutineScopeFacade
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.ConfirmDevicePairing
import ai.passman.domain.connectivity.PairingOwner
import ai.passman.domain.connectivity.PendingPairing
import ai.passman.domain.connectivity.PendingPairingState
import ai.passman.domain.connectivity.model.DeviceIdentityBundle
import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.connectivity.model.SyncPorts
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.keystore.model.KeystoreEvent
import ai.passman.domain.keystore.persistence.KeystoreEventPersistence
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.password.model.PasswordEvent
import ai.passman.domain.password.persistence.PasswordEventPersistence
import ai.passman.domain.password.repository.PasswordRepository
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.domain.settings.RecordSyncOutcome
import ai.passman.domain.settings.SyncPasswords
import ai.passman.domain.settings.exception.TransferFailure
import ai.passman.domain.settings.friendlyMessage
import ai.passman.domain.settings.model.LocalAddress
import ai.passman.domain.settings.model.SyncLogEntry
import ai.passman.domain.settings.model.SyncSessionState
import ai.passman.domain.settings.model.TransferEvent
import ai.passman.domain.settings.persistence.TransferEventPersistence
import ai.passman.domain.settings.repository.SyncLogRepository
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.persistences.InMemoryUserEventsPersistence
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.connectivity.JvmFingerprintService
import ai.passman.platform.crypto.JvmSha256Service
import ai.passman.platform.network.IpAddressProvider
import ai.passman.platform.prefs.EncryptionSettingsFactory
import ai.passman.platform.prefs.impl.LocalTrustedDevicesRepository
import ai.passman.platform.repository.DataServerHandle
import ai.passman.platform.repository.FileTransferRepository
import ai.passman.platform.repository.KtorDataServerHandle
import ai.passman.platform.repository.boundPort
import ai.passman.platform.repository.PasswordEntryIdentity
import ai.passman.platform.repository.unarmedQrPairingSession
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.repo.Platform
import ai.passman.repo.crypto.HybridKeyManager
import ai.passman.repo.crypto.MlDsaKeyManager
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY_HANDLE
import ai.passman.repo.di.PUBLIC_ENCRYPTION_KEY
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import ai.passman.repo.tls.SyncTlsProvider
import ai.passman.repo.tls.TlsIdentity
import com.k2k.test.tls.K2kClientTls
import com.russhwolf.settings.MapSettings
import com.russhwolf.settings.Settings
import java.io.File
import java.lang.reflect.Proxy
import java.net.ConnectException
import java.nio.file.Files
import java.security.Key
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.coroutines.CoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.dsl.module
import org.koin.mp.KoinPlatform

/**
 * Re-pairing under new names on another network leaves one record per peer and allows both
 * devices to sync. Stores saved with duplicate pairings refuse Sync until the extra records
 * are removed, then the retained pairings work again.
 *
 * Everything on the path is the production class - the trusted-device store, [ConfirmDevicePairing],
 * [SyncPasswords], the pinned probe, [ArtifactSyncClient], [FileTransferRepository] and the k2k
 * mTLS server with its authorizer. Only the two things one JVM cannot hold twice are substituted:
 * the fixed data port (each device binds port 0 and peers dial whatever it got) and the vault read
 * behind the push.
 */
class RepairedPeerSyncTest {

    private lateinit var desk: Device
    private lateinit var phone: Device

    @BeforeTest
    fun setUp() {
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
        desk = Device(DESK, deskRsa)
        phone = Device(PHONE, phoneRsa)
    }

    @AfterTest
    fun tearDown() {
        stopKoin()
        desk.root.deleteRecursively()
        phone.root.deleteRecursively()
    }

    @Test
    fun rePairingUnderNewNamesOnTheNewNetworkSyncsBothWays() = runBlocking<Unit> {
        desk.pair(phone, name = HOME_PHONE_NAME, peerAddress = HOME_PHONE)
        phone.pair(desk, name = HOME_DESK_NAME, peerAddress = HOME_DESK)
        desk.pair(phone, name = PHONE_NAME, peerAddress = LOOPBACK)
        phone.pair(desk, name = DESK_NAME, peerAddress = LOOPBACK)

        assertEquals(
            listOf(PHONE_NAME to LOOPBACK),
            desk.devices.getAll().map { it.name to it.lastHost },
        )
        assertEquals(
            listOf(DESK_NAME to LOOPBACK),
            phone.devices.getAll().map { it.name to it.lastHost },
        )

        val run = bilateral(first = desk, firstTarget = PHONE_NAME, second = phone, secondTarget = DESK_NAME)

        assertIs<SyncSessionState.Success>(run.second.last(), "second: ${run.second}")
        assertIs<SyncSessionState.Success>(run.first.last(), "first: ${run.first}")
    }

    @Test
    fun legacyDuplicatesAreRefusedImmediatelyAndRemovingThemRestoresSync() = runBlocking<Unit> {
        desk.pair(phone, name = PHONE_NAME, peerAddress = LOOPBACK)
        phone.pair(desk, name = DESK_NAME, peerAddress = LOOPBACK)
        desk.seedLegacyDuplicate(name = HOME_PHONE_NAME, host = HOME_PHONE)
        phone.seedLegacyDuplicate(name = HOME_DESK_NAME, host = HOME_DESK)

        assertFalse(desk.authorize(SyncOps.PASSWORDS, phone.pin), "two stored pairings share the caller's pin")

        val trace = Trace()
        trace.log(desk.user, "taps Sync -> ${desk.user} chose '$PHONE_NAME'")
        val states = withTimeout(5_000) {
            desk.session(PHONE_NAME, peer = phone).onEach { trace.log(desk.user, it) }.toList()
        }
        val failure = TransferFailure.DuplicatePairing(PHONE_NAME, listOf(HOME_PHONE_NAME))
        val refusal = SyncSessionState.Error(failure, friendlyMessage(failure, ""))
        assertEquals(listOf(SyncSessionState.Idle, refusal), states)

        desk.devices.remove(HOME_PHONE_NAME)
        phone.devices.remove(HOME_DESK_NAME)
        assertTrue(desk.authorize(SyncOps.PASSWORDS, phone.pin), "one stored pairing matches the caller's pin")

        val run = bilateral(first = desk, firstTarget = PHONE_NAME, second = phone, secondTarget = DESK_NAME)

        assertIs<SyncSessionState.Success>(run.second.last(), "second: ${run.second}")
        assertIs<SyncSessionState.Success>(run.first.last(), "first: ${run.first}")
    }

    // ------------------------------------------------------------------ the bilateral session

    private class Run(val first: List<SyncSessionState>, val second: List<SyncSessionState>)

    /**
     * [first] taps Sync and starts retrying before [second] joins, as when someone walks from one
     * device to the other.
     */
    private suspend fun bilateral(
        first: Device,
        firstTarget: String,
        second: Device,
        secondTarget: String,
    ): Run = withTimeout(25_000) {
        val trace = Trace()
        val firstStates = CopyOnWriteArrayList<SyncSessionState>()
        val firstTicks = MutableStateFlow(0)
        trace.log(first.user, "taps Sync -> ${first.user} chose '$firstTarget'")
        val firstJob = launch(Dispatchers.Default) {
            first.session(firstTarget, peer = second).collect { state ->
                trace.log(first.user, state)
                firstStates += state
                if (state is SyncSessionState.AwaitingPeer) firstTicks.update { it + 1 }
            }
        }
        firstTicks.first { it >= 2 }
        delay(300)

        trace.log(second.user, "taps Sync -> ${second.user} chose '$secondTarget'")
        val secondStates = second.session(secondTarget, peer = first).onEach { trace.log(second.user, it) }.toList()
        firstJob.join()
        Run(firstStates.toList(), secondStates)
    }

    private class Trace {
        private val start = System.nanoTime()
        fun log(who: String, what: Any) {
            println("TRACE t+%6.2fs %-5s %s".format((System.nanoTime() - start) / 1e9, who, what))
        }
    }

    // ------------------------------------------------------------------ one device

    private inner class Device(val user: String, private val rsa: KeyPair) {
        val root: File = Files.createTempDirectory("dup-pairing-$user").toFile()
        /**
         * The port this device's data server is bound to, or null while it is down.
         *
         * Bound by the OS when the server starts, never picked in advance: a port chosen with
         * `ServerSocket(0)` and bound seconds later can be taken in between by any test running in
         * parallel, and the peer would then talk to a stranger's listener.
         */
        @Volatile
        var port: Int? = null
            private set
        val pin: String get() = TlsIdentity.fingerprintToPin(fingerprints.fingerprintOf(rsa.public.encoded))

        private val platform = object : Platform() {
            override fun getLocalPath(): String = root.absolutePath
        }
        private val preferences = TestPreferences(user)
        private val crypto = JvmCryptoService()
        private val vaultCipher = PasswordVaultCipher(crypto)
        private val storage = JvmPasswordDatabaseStorage(platform)
        private val stores = ConcurrentHashMap<String, MapSettings>()

        val devices = LocalTrustedDevicesRepository(
            encryptedFactory = object : EncryptionSettingsFactory {
                override fun createEncrypted(name: String): Settings = stores.getOrPut(name) { MapSettings() }
            },
            userPreferences = preferences,
            userEvents = InMemoryUserEventsPersistence(RealContexts),
            coroutinesContextFacade = RealContexts,
        )
        private val syncTls = SyncTlsProvider(preferences, devices)
        private val hybrid = HybridKeyManager(platform, crypto, preferences, devices)
        private val mlDsa = MlDsaKeyManager(platform, crypto, preferences, devices)
        private val fingerprints = JvmFingerprintService(preferences, hybrid, mlDsa)
        private val syncLog = InMemorySyncLog()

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
            ipAddressProvider = NoAddresses,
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

                    override suspend fun stop() {
                        port = null
                        delegate.stop()
                    }
                }
            },
        )

        init {
            runBlocking {
                sessionScope().get<VaultSession>(named(VAULT_SESSION_HANDLE))
                    .bind(vaultCipher.createSession("$user-password").sessionKey)
                storage.write(user, vaultCipher.encryptVault(VAULT, sessionKey()))
            }
        }

        private suspend fun identityBundle(): DeviceIdentityBundle = DeviceIdentityBundle.local(
            rsaSpki = rsa.public.encoded,
            hybridPublicKey = checkNotNull(hybrid.getPublicKeySerialized()),
            mldsaPublicKey = checkNotNull(mlDsa.getPublicKeySerialized()),
        )

        /** The confirm step of a pairing ceremony with [peer], whose bundle arrived from [peerAddress]. */
        suspend fun pair(peer: Device, name: String, peerAddress: String) {
            val pending = PendingPairingState()
            pending.replace(
                PendingPairing(
                    peerBundleBytes = Json.encodeToString(peer.identityBundle()).encodeToByteArray(),
                    safetyNumber = "compared",
                    peerAddress = peerAddress,
                ),
                PairingOwner.current(preferences),
            )
            val confirm = ConfirmDevicePairing(devices, fingerprints, pending, preferences)
            val confirmed = confirm(ConfirmDevicePairing.Parameters(name))
            assertIs<Outcome.Success<TrustedDevice>>(confirmed, "$user pairing '$name': $confirmed")
        }

        /** A real pairing initialises the store before we write the list an older build could leave. */
        suspend fun seedLegacyDuplicate(name: String, host: String) {
            val current = devices.getAll().single()
            val saved = listOf(current.copy(name = name, lastHost = host), current)
            stores.getValue("trusted_devices_$user").putString("devices", Json.encodeToString(saved))
            assertEquals(saved, devices.getAll(), "both names for the same fingerprint must be visible")
        }

        /** What the home screen starts once the user has picked [targetName] in the chooser. */
        suspend fun session(targetName: String, peer: Device): Flow<SyncSessionState> {
            val target = devices.getAll().single { it.name == targetName }
            return SyncPasswords(
                passwordRepository = passwordsVia(peer),
                transferRepository = repository,
                trustedDevices = devices,
                fingerprintService = fingerprints,
                passwordEventPersistence = NoopPasswordEvents,
                recordSyncOutcome = RecordSyncOutcome(syncLog),
                peerProbe = TlsPeerProbe(syncTls, OnPort(peer)),
            )(target)
        }

        suspend fun authorize(op: String, pin: String): Boolean = syncTls.authorize(op, pin)

        /** The transfer half of `LocalPasswordRepository`, dialling [peer]'s port instead of 2323. */
        private fun passwordsVia(peer: Device): PasswordRepository = object : PasswordRepository by unused() {
            private val client = ArtifactSyncClient(syncTls, hybrid, mlDsa, OnPort(peer))

            override suspend fun pushPasswordDatabase(device: TrustedDevice): Outcome<Unit> =
                client.push(SyncArtifact.Passwords, VAULT, "${user.hashCode()}", device, SyncPorts.DATA)

            override suspend fun pullPasswordDatabase(device: TrustedDevice): Outcome<Unit> =
                when (val pulled = client.pull(SyncArtifact.Passwords, device, SyncPorts.DATA)) {
                    is Outcome.Success -> Outcome.Success(Unit)
                    is Outcome.Error -> Outcome.Error(pulled.message, pulled.cause)
                }
        }

        private suspend fun sessionScope() = KoinPlatform.getKoin()
            .getOrCreateScope("session-${preferences.getSessionId()}", named("sessionScope"))

        private suspend fun sessionKey(): VaultSessionKey =
            sessionScope().get<VaultSession>(named(VAULT_SESSION_HANDLE)).require()
    }

    // ------------------------------------------------------------------ fakes

    /**
     * Everything that dials the fixed data port dials [peer]'s bound port instead; two devices in one
     * JVM cannot both own the real one. While [peer]'s server is down the dial is refused, exactly as
     * a closed port on a real device would be.
     */
    private class OnPort(private val peer: Device) : SyncNetwork {
        private fun peerPort(): Int = peer.port ?: throw ConnectException("${peer.user} is not listening")

        override suspend fun downloadFile(name: String, host: String, port: Int, tls: K2kClientTls): ByteArray? =
            SyncNetwork.K2k.downloadFile(name, host, peerPort(), tls)

        override suspend fun uploadFile(
            bytes: ByteArray,
            fileName: String,
            host: String,
            port: Int,
            path: String?,
            tls: K2kClientTls,
        ) = SyncNetwork.K2k.uploadFile(bytes, fileName, host, peerPort(), path, tls)

        override suspend fun requestSyncPull(
            kind: String,
            clientKey: ByteArray,
            host: String,
            port: Int,
            tls: K2kClientTls,
        ): ByteArray? = SyncNetwork.K2k.requestSyncPull(kind, clientKey, host, peerPort(), tls)
    }

    private class InMemorySyncLog : SyncLogRepository {
        private val entries = CopyOnWriteArrayList<SyncLogEntry>()
        override suspend fun append(entry: SyncLogEntry) {
            entries += entry
        }

        override suspend fun recent(): List<SyncLogEntry> = entries.reversed()
        override suspend fun clear() = entries.clear()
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
        override fun events(): SharedFlow<PasswordEvent> = MutableSharedFlow()
        override suspend fun update(event: PasswordEvent) = Unit
    }

    private object NoopPgpEvents : PgpEventPersistence {
        override fun events(): SharedFlow<PgpEvent> = MutableSharedFlow()
        override suspend fun update(event: PgpEvent) = Unit
    }

    private object NoopKeystoreEvents : KeystoreEventPersistence {
        override fun events(): SharedFlow<KeystoreEvent> = MutableSharedFlow()
        override suspend fun update(event: KeystoreEvent) = Unit
    }

    /** The loopback harness supplies no network interfaces for address selection. */
    private object NoAddresses : IpAddressProvider {
        override suspend fun getLocalIpAddress(): String = LOOPBACK
        override suspend fun getLocalAddressCandidates(): List<LocalAddress> = emptyList()
    }

    private companion object {
        const val DESK = "desk"
        const val PHONE = "phone"
        const val LOOPBACK = "127.0.0.1"

        /** Where each device answered on the home network; nothing listens there now. */
        const val HOME_PHONE = "192.168.1.50"
        const val HOME_DESK = "192.168.1.20"
        const val HOME_PHONE_NAME = "Pixel"
        const val HOME_DESK_NAME = "Desktop"
        const val PHONE_NAME = "Pixel 9"
        const val DESK_NAME = "MacBook"

        val deskRsa: KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val phoneRsa: KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

        val VAULT: ByteArray = Json.encodeToString(
            listOf(
                PasswordEntry(
                    id = "1",
                    entryName = "shared",
                    username = "u",
                    password = "p",
                    website = "w",
                    notes = "n",
                    dateCreated = 1_000L,
                    uuid = "uuid-shared",
                ),
            ),
        ).encodeToByteArray()

        fun rsaFor(scopeId: String): KeyPair = if (scopeId.endsWith(DESK)) deskRsa else phoneRsa

        inline fun <reified T : Any> unused(): T = Proxy.newProxyInstance(
            T::class.java.classLoader,
            arrayOf(T::class.java),
        ) { _, method, _ -> error("${method.name} is not part of a sync session") } as T
    }
}
