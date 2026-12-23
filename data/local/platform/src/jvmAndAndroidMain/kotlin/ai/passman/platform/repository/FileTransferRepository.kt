package ai.passman.platform.repository

import ai.passman.crypto.CryptoKey
import ai.passman.crypto.io.ArtifactDirectoryBusyException
import ai.passman.crypto.vault.VaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.repo.crypto.HybridKeyManager
import ai.passman.repo.crypto.MlDsaKeyManager
import ai.passman.platform.network.IpAddressProvider
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.vault.PortableVaultFormat
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.repo.Platform
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY_HANDLE
import ai.passman.repo.di.PUBLIC_ENCRYPTION_KEY
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import ai.passman.repo.tls.SyncTlsProvider
import ai.passman.repo.tls.TlsIdentity
import ai.passman.logging.KLogger
import ai.passman.domain.base.CoroutineScopeFacade
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.QrPairingSession
import ai.passman.domain.connectivity.model.DeviceIdentityBundle
import ai.passman.domain.connectivity.model.PairingQrPayload
import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.connectivity.model.SyncPorts
import ai.passman.domain.keystore.model.KeystoreEvent
import ai.passman.domain.keystore.persistence.KeystoreEventPersistence
import ai.passman.domain.password.model.PasswordEvent
import ai.passman.domain.password.persistence.PasswordEventPersistence
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.domain.settings.model.LocalAddress
import ai.passman.domain.settings.model.ReconcileAction
import ai.passman.domain.settings.model.TransferEvent
import ai.passman.domain.settings.persistence.TransferEventPersistence
import ai.passman.domain.settings.repository.SyncSessionLease
import ai.passman.domain.settings.repository.TransferRepository
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.repository.UserPreferences
import com.k2k.test.server.HandlerBusyException
import com.k2k.test.server.startServer
import com.k2k.test.server.PairingBundleExchange
import com.k2k.test.tls.K2kServerTls
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.ApplicationStarting
import io.ktor.server.application.call
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.netty.channel.ChannelHandler
import io.netty.channel.ChannelHandlerContext
import io.netty.channel.ChannelOutboundHandlerAdapter
import io.netty.channel.ChannelPromise
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.koin.core.qualifier.named
import org.koin.mp.KoinPlatform
import java.io.File
import java.net.BindException
import kotlin.uuid.Uuid
import java.nio.file.DirectoryIteratorException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.security.Key

/**
 * Shared receive-side server + reconcile logic for desktop and android.
 * Local-IP lookup is delegated to a platform service because it requires platform APIs
 * (NetworkInterface on desktop, WifiManager on android).
 *
 * ## Wire format and at-rest format are separate decisions
 *
 * What arrives on the wire may be classical (v2), hybrid (v3) or signed hybrid (v4) — which of
 * those the *sender's pairing* permits is decided per authenticated caller in
 * [InboundSyncPolicy.decryptInbound], keyed on the SPKI pin the k2k server threads through to every
 * upload and sync-pull handler.
 * What is *stored* afterwards is always a suite-5 vault sealed under this device's own session key. Re-sealing an inbound payload under RSA, which is
 * what this used to do, silently dragged a migrated account back onto the wrapping the vault
 * migration exists to remove: one sync and the vault was RSA-wrapped again, with a
 * `.premigration.v2` artifact beside it describing a state the vault had returned to.
 *
 * Staged files written by an older build are still read through the legacy path, because the update
 * may find one already sitting in `database/tmp`.
 */
class FileTransferRepository internal constructor(
    private val platform: Platform,
    private val coroutineScopeFacade: CoroutineScopeFacade,
    private val coroutinesContextFacade: CoroutinesContextFacade,
    private val transferEventPersistence: TransferEventPersistence,
    private val passwordEventPersistence: PasswordEventPersistence,
    private val passwordDatabaseStorage: PasswordDatabaseStorage,
    private val pgpEventPersistence: PgpEventPersistence,
    private val keystoreEventPersistence: KeystoreEventPersistence,
    private val userPreferences: UserPreferences,
    private val ipAddressProvider: IpAddressProvider,
    private val syncTlsProvider: SyncTlsProvider,
    private val hybridKeyManager: HybridKeyManager,
    private val mlDsaKeyManager: MlDsaKeyManager,
    private val vaultCipher: VaultCipher,
    private val entryIdentity: PasswordEntryIdentity,
    private val qrPairingSession: QrPairingSession,
    private val portableVaultFormat: PortableVaultFormat? = null,
    private val dataPort: Int = SyncPorts.DATA,
    private val pairingPort: Int = SyncPorts.PAIRING,
    private val serverFactory: (NettyServer) -> DataServerHandle = ::KtorDataServerHandle,
) : TransferRepository {
    private val tmpDir = "${platform.getLocalPath()}/database/tmp"
    private var embeddedServer: DataServerHandle? = null
    private var pairingServer: EmbeddedServer<NettyApplicationEngine, NettyApplicationEngine.Configuration>? = null

    private val epochs = LinkedHashMap<Long, HandshakeEpoch>()
    private var nextEpochId = 0L

    // The last push that raised a conflict, i.e. that left a file in the single staging slot.
    private var stagedPush: StagedPush? = null

    private val handshakeLock = Any()

    // Engines a failed stop may have left listening; a later start closes them.
    private val orphanedServers = mutableListOf<DataServerHandle>()

    // Start and stop serialise under this lock, mirroring pairingServerLock below: a start
    // arriving mid-stop must wait for the teardown to actually finish (or discover it never
    // touched the server, because another lease is still held) rather than observe a
    // half-torn-down server, and two concurrent starts must not both decide they are "the first"
    // and bind the port twice.
    private val transferServerLock = Mutex()

    // The pairing listener instead starts and stops inline under this lock. Its callers sequence
    // stop-then-start restarts around every ceremony and rely on teardown really tearing down,
    // which only works when start has finished (or failed) by the time it returns.
    private val pairingServerLock = Mutex()

    // The two collaborators this class delegates to are built here rather than injected: they are an
    // internal decomposition, not a DI seam, so the constructor above stays the one every caller and
    // every test already writes. The session-scope lookups stay on this side and cross as lambdas.
    private val inboundSyncPolicy = InboundSyncPolicy(
        syncTlsProvider = syncTlsProvider,
        hybridKeyManager = hybridKeyManager,
        mlDsaKeyManager = mlDsaKeyManager,
        legacyPrivateKey = { sessionScope().get<Key>(named(PRIVATE_DECRYPTION_KEY)) },
    )

    private val vaultReconciler = VaultReconciler(
        passwordDatabaseStorage = passwordDatabaseStorage,
        userPreferences = userPreferences,
        vaultCipher = vaultCipher,
        entryIdentity = entryIdentity,
        tmpDir = tmpDir,
        sessionKey = { sessionKey() },
        legacyKeyHandle = { legacyKeyHandle() },
        portableVaultFormat = portableVaultFormat,
    )

    init {
        File(tmpDir).mkdirs()
    }

    // Credits both of two identical leases deliberately; a caller with no pin credits neither.
    private fun recordInbound(artifact: String, senderPin: String?, isPush: Boolean) {
        val pin = senderPin?.takeIf { it.isNotBlank() } ?: return
        val completed = synchronized(handshakeLock) {
            epochs.values.filter { it.matches(artifact, pin) && it.credit(pin, isPush) }
        }
        completed.forEach { it.complete.value = true }
    }

    // [pushed] is stat'd at the source, never off the shared slot: see processUploadedFile.
    private fun recordStagedPush(senderPin: String?, pushed: StagedBytes) = synchronized(handshakeLock) {
        val pin = senderPin?.takeIf { it.isNotBlank() }
        stagedPush = pin?.let {
            StagedPush(
                sender = it,
                epochIds = epochs.filterValues { epoch -> epoch.matches(SyncOps.PASSWORDS, it) }.keys.toSet(),
                length = pushed.length,
                mtime = pushed.mtime,
            )
        }
    }

    private suspend fun dropRedundantStagedVault(id: Long) {
        val record = synchronized(handshakeLock) {
            val epoch = epochs[id] ?: return@synchronized null
            if (!epoch.attributed(SyncOps.PASSWORDS)) return@synchronized null
            stagedPush?.takeIf { it.sender == epoch.pin && id in it.epochIds }
        } ?: return
        withContext(coroutinesContextFacade.io) {
            if (vaultReconciler.dropStagedVaultIfRedundant(record)) {
                synchronized(handshakeLock) { if (stagedPush == record) stagedPush = null }
            }
        }
    }

    /** "Busy, ask again" for the one throw that happens before [block] runs; every other stays a 500. */
    private inline fun <T> refuseIfBusy(what: String, block: () -> T): T = try {
        block()
    } catch (busy: ArtifactDirectoryBusyException) {
        KLogger.i { "$what: the artifact directory is busy; telling the peer to retry" }
        throw HandlerBusyException(busy.message ?: what)
    }

    override suspend fun getIpAddress(): String = ipAddressProvider.getLocalIpAddress()

    override suspend fun getLocalAddresses(): List<LocalAddress> =
        ipAddressProvider.getLocalAddressCandidates()

    // Mints on every call, join included; binds inline; NonCancellable so a cancel landing after
    // the mint cannot discard a lease nothing is then able to release.
    override suspend fun startTransferServer(artifact: String, peerFingerprint: String?): SyncSessionLease =
        withContext(NonCancellable + coroutinesContextFacade.default) {
            transferServerLock.withLock {
                val lease = mintEpoch(artifact, peerFingerprint)
                if (embeddedServer != null) {
                    KLogger.d { "startTransferServer: already running, leases=${leaseCount()}" }
                    return@withLock lease
                }

                coroutineScopeFacade.transferScope.cancel()
                coroutineScopeFacade.transferScope =
                    CoroutineScope(coroutinesContextFacade.default + SupervisorJob())
                runCatching {
                    // Absent material is a failure, never a plaintext fallback.
                    val serverTls = syncTlsProvider.serverTls()
                        ?: error("no TLS material for the data server; refusing to serve in the clear")
                    KLogger.i { "start server (mTLS)" }
                    bindDataServer(serverTls)
                }.onFailure {
                    embeddedServer = null
                    dropEpoch(lease.id)
                    if (it is CancellationException) throw it
                    KLogger.e(it) { "transfer server failed to start" }
                }.getOrThrow()
                lease
            }
        }

    private suspend fun bindDataServer(serverTls: K2kServerTls) {
        stopOrphanedServers()
        embeddedServer = dataServer(serverTls)
        runCatching { embeddedServer?.start() }.getOrElse { failure ->
            if (failure !is BindException) throw failure
            KLogger.w { "data port busy; retrying the bind once" }
            stopOrphanedServers()
            delay(REBIND_RETRY_MS)
            embeddedServer = dataServer(serverTls)
            embeddedServer?.start()
        }
    }

    private suspend fun stopOrphanedServers() {
        val orphans = orphanedServers.toList()
        orphanedServers.clear()
        orphans.forEach { orphan ->
            runCatching { orphan.stop() }.onFailure {
                if (it is CancellationException) throw it
                KLogger.e(it) { "orphaned data server would not stop; the port may still be held" }
                orphanedServers += orphan
            }
        }
    }

    private fun mintEpoch(artifact: String, peerFingerprint: String?): Lease = synchronized(handshakeLock) {
        val id = nextEpochId++
        // Blank is not a pin: normalised to "names no peer" so nothing can credit it by accident.
        val pin = peerFingerprint?.takeIf { it.isNotBlank() }?.let(TlsIdentity::fingerprintToPin)
        val epoch = HandshakeEpoch(artifact, pin)
        epochs[id] = epoch
        Lease(id, epoch)
    }

    private fun dropEpoch(id: Long): Int? = synchronized(handshakeLock) {
        if (epochs.remove(id) == null) null else epochs.size
    }

    private fun leaseCount(): Int = synchronized(handshakeLock) { epochs.size }

    private suspend fun releaseLease(id: Long) {
        withContext(NonCancellable + coroutinesContextFacade.default) {
            transferServerLock.withLock {
                val remaining = dropEpoch(id) ?: return@withLock
                KLogger.d { "releaseLease: leases=$remaining" }
                if (remaining > 0) return@withLock

                val stopping = embeddedServer
                embeddedServer = null
                try {
                    stopping?.stop()
                } catch (cancellation: CancellationException) {
                    throw cancellation
                } catch (failure: Throwable) {
                    KLogger.e(failure) { "transfer server stop failed; the port may still be held" }
                    if (stopping != null) orphanedServers += stopping
                }
            }
        }
    }

    private fun dataServer(serverTls: K2kServerTls): DataServerHandle = serverFactory(
        startServer(
            port = dataPort,
            tempFilePath = tmpDir,
            getFileFromName = ::processFileRequest,
            onFileUploaded = ::processUploadedFile,
            artifactUploadHandlers = artifactUploadHandlers(),
            syncPullHandlers = syncPullHandlers(),
            serverTls = serverTls,
            // Narrow each paired device to only its permitted ops (esp. gate pgp-import).
            authorizer = syncTlsProvider::authorize,
            // k2k creates upload temp files owner-only, and falls back to the process
            // umask on a filesystem with no POSIX attribute view. The fallback still
            // completes the upload, so without this hook a device where it happens
            // writes decrypted-payload-sized files at umask permissions and says
            // nothing — a silent downgrade, invisible in a bug report. Log it loudly:
            // if this ever fires, it is a real finding and not noise.
            onInsecureTempFile = { path ->
                KLogger.e { "upload temp file could not be made owner-only: $path" }
            },
        ),
    )

    // Internal so a test reads the routes the server registers rather than restating the names.
    internal fun artifactUploadHandlers() = mapOf(
        SyncOps.PGP to ::processPgpKeysUploaded,
        SyncOps.KEYSTORE to ::processKeystoreUploaded,
    )

    internal fun syncPullHandlers() = mapOf(
        SyncOps.PASSWORDS to ::providePasswordSyncPull,
        SyncOps.PGP to ::providePgpSyncPull,
        SyncOps.KEYSTORE to ::provideKeystoreSyncPull,
    )

    /**
     * Plaintext listener used ONLY during the explicit pairing ceremony. It retains the legacy RSA
     * public-key fetch and adds the bounded identity-bundle exchange; its k2k pairing mode does not
     * register any vault, PGP, keystore, upload, or sync-pull route. It runs on a separate port
     * from the TLS-only data server and only while the Trusted Devices screen is visible.
     *
     * Unlike the transfer server this starts inline, not in a launched coroutine: the Trusted
     * Devices screen restarts the listener with stop-then-start around every ceremony and its
     * teardown must be able to trust that a returned stop left nothing behind. A fire-and-forget
     * start can interleave with a subsequent stop and leak a plaintext listener no caller can
     * ever reach again.
     */
    override suspend fun startPairingServer() {
        withContext(coroutinesContextFacade.default) {
            pairingServerLock.withLock {
                if (pairingServer != null) {
                    KLogger.d { "startPairingServer: already running, no-op" }
                    return@withLock
                }
                runCatching {
                    KLogger.i { "start pairing server (plaintext, public identity exchange only)" }
                    pairingServer = startServer(
                        port = pairingPort,
                        tempFilePath = tmpDir,
                        getFileFromName = ::processPairingFileRequest,
                        // Three-arg on purpose: the plaintext pairing listener has no verified caller
                        // pin by design, and it never accepts uploads regardless.
                        onFileUploaded = { _, _, _ -> /* pairing server never accepts uploads */ },
                        pairingBundleExchange = PairingBundleExchange(
                            localBundle = { Json.encodeToString(localDeviceIdentityBundle()).encodeToByteArray() },
                            validatePeerBundle = ::isValidPairingBundle,
                            // A received bundle is still never retained here; QrPairingSession only
                            // arms PendingPairing when a QR nonce is registered and the possession
                            // proof verifies. Its verdict decides whether the listener's
                            // single-accept slot burns.
                            onPeerBundle = { bundle, proof, remoteHost ->
                                qrPairingSession.onInboundBundle(bundle, proof, remoteHost)
                            },
                        ),
                    )
                    pairingServer?.start()
                }.onFailure {
                    KLogger.e(it) { "pairing server failed to start" }
                    pairingServer = null
                }
            }
        }
    }

    /** For tests to read the bound port after [startPairingServer] has returned. */
    internal suspend fun boundPairingPort(): Int? =
        pairingServer?.engine?.resolvedConnectors()?.first()?.port

    override suspend fun stopPairingServer() {
        withContext(coroutinesContextFacade.default) {
            pairingServerLock.withLock {
                KLogger.d { "stopPairingServer" }
                pairingServer?.stop(gracePeriodMillis = 500, timeoutMillis = 2_000)
                pairingServer = null
            }
        }
    }

    private suspend fun processPairingFileRequest(fileName: String): ByteArray = when (fileName) {
        "publicKey" -> processFileRequest("publicKey")
        else -> byteArrayOf()
    }

    private suspend fun localDeviceIdentityBundle(): DeviceIdentityBundle {
        val sessionScope = sessionScope()
        val rsaPublicKey: Key = sessionScope.get(named(PUBLIC_ENCRYPTION_KEY))
        val hybridPublicKey = hybridKeyManager.getPublicKeySerialized()
            ?: error("hybrid public key unavailable for pairing")
        val mldsaPublicKey = mlDsaKeyManager.getPublicKeySerialized()
            ?: error("ML-DSA public key unavailable for pairing")
        return DeviceIdentityBundle.local(
            rsaSpki = rsaPublicKey.encoded,
            hybridPublicKey = hybridPublicKey,
            mldsaPublicKey = mldsaPublicKey,
        )
    }

    private fun isValidPairingBundle(bytes: ByteArray): Boolean = runCatching {
        Json.decodeFromString<DeviceIdentityBundle>(bytes.decodeToString())
    }.isSuccess

    override suspend fun isTransferServerRunning(): Boolean = embeddedServer != null

    private suspend fun processFileRequest(fileName: String): ByteArray = when (fileName) {
        "publicKey" -> {
            KLogger.d { "return public key" }
            val sessionScope = sessionScope()
            val key: Key = sessionScope.get(named(PUBLIC_ENCRYPTION_KEY))
            key.encoded
        }
        "hybridPublicKey" -> {
            // Post-quantum recipient key, served over the mTLS-authenticated data server so a paired
            // peer can encrypt suite-v3 payloads to this device.
            hybridKeyManager.getPublicKeySerialized() ?: byteArrayOf()
        }
        "mldsaPublicKey" -> mlDsaKeyManager.getPublicKeySerialized() ?: byteArrayOf()
        else -> byteArrayOf()
    }

    internal suspend fun processUploadedFile(fileBytes: ByteArray, fileName: String, senderPin: String?) {
        withContext(coroutinesContextFacade.io) {
            kotlin.runCatching {
                KLogger.d { "processUploadedFile, $fileName, size: ${fileBytes.size}" }
                // Resolve WHO sent this before any decrypt or staging, then decrypt under that device's
                // pairing policy. What is accepted on the wire (legacy v2/v3 vs. strict signed v4) is a
                // property of the sender's pairing, not of the payload's own claims. The decrypted
                // payload is then sealed to the *local* at-rest format — suite 5, under this device's
                // session key. The staged copy under the logical name is what executeReconcileAction
                // consumes on conflict, and on the no-conflict path below it is copied straight in as
                // the vault, so it has to be in exactly the format a vault read expects.
                val plaintext = inboundSyncPolicy.decryptInbound(inboundSyncPolicy.trustedSender(senderPin), fileBytes)
                // Staged under a name this device chose, not the one the upload carried: the sender
                // builds `fileName` from its OWN username hash, and the reconcile action looks for this
                // device's. See VaultStaging.
                //
                // Written to a unique temp and renamed into place, never written in place. The reconcile
                // captures the staged name by renaming it away, and a rename that lands inside a direct
                // write follows the inode: the reconcile would read a truncated vault and delete a
                // payload whose sender was already told 200. A rename cannot be seen half-done.
                val tmpFile = File(tmpDir, VaultStaging.INBOUND_VAULT)
                val incoming = File(tmpDir, "${VaultStaging.INCOMING_PREFIX}${Uuid.random()}")
                val pushed = try {
                    incoming.writeBytes(vaultCipher.encryptVault(plaintext, sessionKey()))
                    // Stat what THIS sender pushed, before the publish rather than after it. The
                    // rename keeps the inode, so these still describe the bytes that land in the
                    // slot — while everything between the move and recordStagedPush below suspends,
                    // and a second peer's push renaming into the shared slot during that window
                    // used to be filed under this sender's attribution. That is what then
                    // authorised deleting it once this sender's handshake completed.
                    val stat = StagedBytes(incoming.length(), incoming.lastModified())
                    Files.move(
                        incoming.toPath(),
                        tmpFile.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE,
                    )
                    stat
                } finally {
                    incoming.delete()
                }
                val user = userPreferences.getUser() as AppUser.LoggedIn

                // Inline, NOT launched. k2k answers the peer 200 the moment this function returns
                // normally and 500 if it throws, so anything the peer is being told succeeded has to
                // have happened by then. With the write inside a launched coroutine the peer was told
                // its vault had landed while the write was still pending — and if it then failed, the
                // peer had already recorded a successful sync and would not send again.
                //
                // Through the storage interface, not a raw copy onto the vault path. The raw copy
                // bypassed the write monitor, the cross-process lock, the atomic publish, the `.bak`
                // generation and `SecureFiles.ownerOnly` — it was the one writer that falsified
                // "every writer goes through this object", on the file whose loss is the worst
                // outcome the product has.
                val conflict = passwordDatabaseStorage.exists(user.userName) &&
                    passwordDatabaseStorage.read(user.userName).isNotEmpty()

                if (conflict) {
                    recordStagedPush(senderPin, pushed)
                } else {
                    passwordDatabaseStorage.write(user.userName, tmpFile.readBytes())
                    tmpFile.delete()
                    recordStagedPush(senderPin = null, pushed = pushed)
                    KLogger.d { "processUploadedFile, auto-imported into the vault for ${user.userName}" }
                }

                // Notifications stay launched, and deliberately so: these are MutableSharedFlows with a
                // small buffer that SUSPEND on overflow, so emitting inline would let a slow collector
                // on the UI hold the peer's HTTP response open. A dropped notification costs a screen
                // refresh; a dropped write costs the vault.
                KLogger.d { "processUploadedFile, transfer event conflict=$conflict" }
                coroutineScopeFacade.transferScope.launch {
                    if (!conflict) passwordEventPersistence.update(PasswordEvent.Updated)
                    transferEventPersistence.update(TransferEvent.PassFileReceived(conflict = conflict))
                }
            }.onFailure {
                if (it is CancellationException) throw it
                KLogger.e(it) { "failed to process upload file" }
            }.getOrThrow()
        }
        recordInbound(SyncOps.PASSWORDS, senderPin, isPush = true)
    }

    internal suspend fun processPgpKeysUploaded(fileBytes: ByteArray, fileName: String, senderPin: String?) {
        withContext(coroutinesContextFacade.io) {
            kotlin.runCatching {
                KLogger.d { "processPgpKeysUploaded, $fileName, size: ${fileBytes.size}" }
                val decryptedBundle = inboundSyncPolicy.decryptInbound(inboundSyncPolicy.trustedSender(senderPin), fileBytes)
                val user = userPreferences.getUser() as AppUser.LoggedIn
                val destDir = File("${platform.getLocalPath()}/pgp/${user.userName}")
                refuseIfBusy("pgp keys upload") { DirectoryBundler.unbundle(decryptedBundle, destDir) }

                coroutineScopeFacade.transferScope.launch {
                    pgpEventPersistence.update(PgpEvent.KeyModified)
                    transferEventPersistence.update(TransferEvent.PgpKeysReceived)
                }
            }.onFailure {
                if (it is CancellationException || it is HandlerBusyException) throw it
                KLogger.e(it) { "failed to process pgp keys upload" }
            }.getOrThrow()
        }
        recordInbound(SyncOps.PGP, senderPin, isPush = true)
    }

    internal suspend fun processKeystoreUploaded(fileBytes: ByteArray, fileName: String, senderPin: String?) {
        withContext(coroutinesContextFacade.io) {
            kotlin.runCatching {
                KLogger.d { "processKeystoreUploaded, $fileName, size: ${fileBytes.size}" }
                val decryptedBundle = inboundSyncPolicy.decryptInbound(inboundSyncPolicy.trustedSender(senderPin), fileBytes)
                val user = userPreferences.getUser() as AppUser.LoggedIn
                val destDir = File("${platform.getLocalPath()}/keystore/${user.userName}")
                // Never let an inbound keystore push replace the device's primary login keystore.
                val excluded = DirectoryBundler.syncExclusions(user.userName)
                refuseIfBusy("keystore upload") {
                    DirectoryBundler.unbundle(decryptedBundle, destDir, excludeBaseNames = excluded)
                }

                coroutineScopeFacade.transferScope.launch {
                    keystoreEventPersistence.update(KeystoreEvent.Updated)
                    transferEventPersistence.update(TransferEvent.KeystoreReceived)
                }
            }.onFailure {
                if (it is CancellationException || it is HandlerBusyException) throw it
                KLogger.e(it) { "failed to process keystore upload" }
            }.getOrThrow()
        }
        recordInbound(SyncOps.KEYSTORE, senderPin, isPush = true)
    }

    internal suspend fun providePasswordSyncPull(clientPublicKeyBytes: ByteArray, callerPin: String?): ByteArray? {
        val result = withContext(coroutinesContextFacade.io) {
            runCatching {
                val caller = inboundSyncPolicy.trustedSender(callerPin)
                val user = userPreferences.getUser() as AppUser.LoggedIn
                if (!passwordDatabaseStorage.exists(user.userName)) return@runCatching null
                val stored = passwordDatabaseStorage.read(user.userName)
                if (stored.isEmpty()) return@runCatching null

                val decrypted = vaultReconciler.openVault(stored)
                inboundSyncPolicy.sealSyncPullResponse(caller, decrypted, clientPublicKeyBytes)
            }.onFailure {
                if (it is CancellationException) throw it
                KLogger.e(it) { "providePasswordSyncPull failed" }
            }.getOrThrow()
        }
        // Record the completed handshake only after the response is built. Phase B releases on it
        // while this call is still in flight; KtorDataServerHandle.stop waits for the call to
        // finish sending before the server goes down.
        recordInbound(SyncOps.PASSWORDS, callerPin, isPush = false)
        return result
    }

    internal suspend fun providePgpSyncPull(clientPublicKeyBytes: ByteArray, callerPin: String?): ByteArray? {
        val result = withContext(coroutinesContextFacade.io) {
            runCatching {
                val caller = inboundSyncPolicy.trustedSender(callerPin)
                val user = userPreferences.getUser() as AppUser.LoggedIn
                val pgpDir = File("${platform.getLocalPath()}/pgp/${user.userName}")
                if (!hasPullSourceEntries(pgpDir)) return@runCatching null

                val bundle = refuseIfBusy("pgp sync pull") { DirectoryBundler.bundle(pgpDir) }
                inboundSyncPolicy.sealSyncPullResponse(caller, bundle, clientPublicKeyBytes)
            }.onFailure {
                if (it is CancellationException || it is HandlerBusyException) throw it
                KLogger.e(it) { "providePgpSyncPull failed" }
            }.getOrThrow()
        }
        recordInbound(SyncOps.PGP, callerPin, isPush = false)
        return result
    }

    internal suspend fun provideKeystoreSyncPull(clientPublicKeyBytes: ByteArray, callerPin: String?): ByteArray? {
        val result = withContext(coroutinesContextFacade.io) {
            runCatching {
                val caller = inboundSyncPolicy.trustedSender(callerPin)
                val user = userPreferences.getUser() as AppUser.LoggedIn
                val keystoreDir = File("${platform.getLocalPath()}/keystore/${user.userName}")
                if (!hasPullSourceEntries(keystoreDir)) return@runCatching null

                // Don't ship the user's primary login keystore to the peer.
                val excluded = DirectoryBundler.syncExclusions(user.userName)
                val bundle = refuseIfBusy("keystore sync pull") {
                    DirectoryBundler.bundle(keystoreDir, excludeBaseNames = excluded)
                }
                inboundSyncPolicy.sealSyncPullResponse(caller, bundle, clientPublicKeyBytes)
            }.onFailure {
                if (it is CancellationException || it is HandlerBusyException) throw it
                KLogger.e(it) { "provideKeystoreSyncPull failed" }
            }.getOrThrow()
        }
        recordInbound(SyncOps.KEYSTORE, callerPin, isPush = false)
        return result
    }

    // Only absence at open or a confirmed empty listing counts as a successful no-content pull.
    private fun hasPullSourceEntries(directory: File): Boolean {
        val entries = try {
            Files.newDirectoryStream(directory.toPath())
        } catch (_: NoSuchFileException) {
            return false
        }
        return entries.use {
            try {
                it.iterator().hasNext()
            } catch (failure: DirectoryIteratorException) {
                throw failure.cause ?: failure
            }
        }
    }

    override suspend fun executeReconcileAction(reconcileAction: ReconcileAction): Outcome<Unit> =
        vaultReconciler.executeReconcileAction(reconcileAction)

    override suspend fun hasStagedVault(): Boolean =
        withContext(coroutinesContextFacade.io) { vaultReconciler.hasStagedVault() }

    private suspend fun sessionScope() = KoinPlatform.getKoin().getOrCreateScope(
        "session-${userPreferences.getSessionId()}",
        named("sessionScope"),
    )

    /**
     * The unwrapped device master key for this session.
     *
     * Fails loudly when nothing is bound rather than degrading: every caller here is about to either
     * write the vault or serve it to a peer, and doing that without a session key is not a milder
     * outcome than an exception.
     */
    private suspend fun sessionKey(): VaultSessionKey =
        sessionScope().get<VaultSession>(named(VAULT_SESSION_HANDLE)).require()

    /**
     * The lazy legacy-RSA lookup `VaultCipher.decryptVault` consults for pre-suite-5 bytes, resolved
     * against this session's scope.
     *
     * Two stages because that provider is not a suspending function: the scope is resolved here,
     * suspending, and the key itself only if a legacy envelope actually turns up — so the ordinary
     * path never opens the PKCS#12 identity store. `runCatching` because the definition takes two
     * parameters and fails rather than returning null on a scope login never warmed; either way the
     * answer is "no legacy key", which `decryptVault` reports as a typed failure instead of a crash.
     */
    private suspend fun legacyKeyHandle(): () -> CryptoKey? {
        val scope = sessionScope()
        return { runCatching { scope.get<CryptoKey>(named(PRIVATE_DECRYPTION_KEY_HANDLE)) }.getOrNull() }
    }

    private inner class Lease(val id: Long, epoch: HandshakeEpoch) : SyncSessionLease {
        override val peerHandshakeComplete: StateFlow<Boolean> = epoch.complete
        override suspend fun dropRedundantStagedVault() = dropRedundantStagedVault(id)
        override suspend fun release() = releaseLease(id)
    }

    internal companion object {
        private const val REBIND_RETRY_MS = 500L
    }
}

// Peer identity is half the key; a null [peerPin] names no peer and is credited by nothing.
private class HandshakeEpoch(private val artifact: String, private val peerPin: String?) {
    private val pushedBy = mutableSetOf<String>()
    private val pulledBy = mutableSetOf<String>()
    val complete = MutableStateFlow(false)

    val pin: String? get() = peerPin

    fun matches(artifact: String, senderPin: String): Boolean =
        this.artifact == artifact && peerPin != null && peerPin == senderPin

    /** This peer pushed to us AND pulled from us for [artifact], during this lease. */
    fun attributed(artifact: String): Boolean =
        this.artifact == artifact && peerPin != null && peerPin in pushedBy && peerPin in pulledBy

    fun credit(senderPin: String, isPush: Boolean): Boolean {
        if (isPush) pushedBy += senderPin else pulledBy += senderPin
        return pushedBy.any { it in pulledBy }
    }
}

internal typealias NettyServer = EmbeddedServer<NettyApplicationEngine, NettyApplicationEngine.Configuration>

internal interface DataServerHandle {
    suspend fun start()
    suspend fun stop()
}

/**
 * The data server as [FileTransferRepository] starts and stops it.
 *
 * [stop] waits until every response already in flight has reached the socket before it stops the
 * engine. Ktor stops Netty's acceptor with no quiet period and then shuts the worker loops down, and
 * a worker loop closes every connection it holds the moment its shutdown begins: the grace period
 * only keeps its thread alive for queued tasks. So a stop closes any response not yet written. The
 * sync session releases its lease as soon as the peer's final pull is recorded, which is inside that
 * pull's own handler, so without the wait the stop raced exactly that response and the peer failed
 * with "unexpected end of stream" whenever the response was the slower of the two.
 *
 * One count covers a response end to end, with no gap between the two halves:
 * - a call counts from the Setup phase until Ktor has issued its response writes. Ktor runs the
 *   handler off the I/O thread and issues the writes later on it; [NettyApplicationCall.responseWriteJob]
 *   completes only after they are issued.
 * - each write counts from the moment Ktor issues it until its promise completes, which TLS and the
 *   transport do only once the encrypted bytes are on the socket ([UnwrittenWrites]).
 * A write is issued, and counted, before the job that releases its call completes.
 */
internal class KtorDataServerHandle(private val engine: NettyServer) : DataServerHandle {
    private val inFlight = MutableStateFlow(0)

    override suspend fun start() {
        // Counted from the first call: the application is built inside start(), before the
        // engine accepts anything, and ApplicationStarting is raised as it is.
        engine.monitor.subscribe(ApplicationStarting) { application ->
            application.intercept(ApplicationCallPipeline.Setup) {
                inFlight.update { it + 1 }
                try {
                    proceed()
                } finally {
                    val writes = (call as? NettyApplicationCall)?.responseWriteJob
                    if (writes == null) {
                        inFlight.update { it - 1 }
                    } else {
                        writes.invokeOnCompletion { inFlight.update { it - 1 } }
                    }
                }
            }
        }
        // Read when the engine binds, so it must be in place before start().
        val configure = engine.engineConfig.channelPipelineConfig
        engine.engineConfig.channelPipelineConfig = {
            configure()
            // Right in front of Ktor's HTTP/1.1 handler, whose context issues every response
            // write: the first handler each write passes, before encoding and TLS.
            addBefore(KTOR_HTTP1_HANDLER, UNWRITTEN_WRITES, UnwrittenWrites(inFlight))
        }
        engine.start()
    }

    override suspend fun stop() {
        // Bounded, so a peer that stalls mid-upload or stops reading cannot hold the port: past
        // the bound the stop goes ahead and cuts it, as it always did.
        withTimeoutOrNull(DRAIN_TIMEOUT_MS) { inFlight.first { it == 0 } }
        engine.stopSuspend(gracePeriodMillis = 1_500, timeoutMillis = 4_000)
    }

    /**
     * Counts each write until its promise completes. Behind it the HTTP codec completes the promise
     * when all its encoded parts are written, and SslHandler hands the plaintext promises to the
     * write of the encrypted record, which the transport completes once it is on the socket.
     * A failed or cancelled write completes its promise too.
     */
    @ChannelHandler.Sharable
    private class UnwrittenWrites(private val count: MutableStateFlow<Int>) : ChannelOutboundHandlerAdapter() {
        override fun write(ctx: ChannelHandlerContext, msg: Any, promise: ChannelPromise) {
            val tracked = promise.unvoid()
            count.update { it + 1 }
            tracked.addListener { count.update { it - 1 } }
            ctx.write(msg, tracked)
        }
    }

    private companion object {
        const val DRAIN_TIMEOUT_MS = 4_000L

        /** The name Ktor's NettyChannelInitializer gives its HTTP/1.1 handler. */
        const val KTOR_HTTP1_HANDLER = "http1"
        const val UNWRITTEN_WRITES = "passman-unwritten-writes"
    }
}
