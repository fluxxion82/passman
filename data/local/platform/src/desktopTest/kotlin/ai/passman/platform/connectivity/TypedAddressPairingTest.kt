package ai.passman.platform.connectivity

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.BeginDevicePairing
import ai.passman.domain.connectivity.ConfirmDevicePairing
import ai.passman.domain.connectivity.GetStoredSafetyNumber
import ai.passman.domain.connectivity.PairingOwner
import ai.passman.domain.connectivity.PendingPairing
import ai.passman.domain.connectivity.PendingPairingState
import ai.passman.domain.connectivity.model.DeviceIdentityBundle
import ai.passman.domain.connectivity.model.SafetyNumber
import ai.passman.domain.connectivity.service.FingerprintService
import ai.passman.domain.settings.exception.TransferFailure
import ai.passman.platform.connectivity.ManualPairingTest.FakeTrustedDevicesRepository
import ai.passman.platform.connectivity.ManualPairingTest.SwitchableUser
import ai.passman.platform.repository.startOnEphemeralPort
import com.k2k.test.client.downloadPairingBundle
import com.k2k.test.client.uploadPairingBundle
import com.k2k.test.server.PairingBundleExchange
import com.k2k.test.server.startServer
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.connector
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

class TypedAddressPairingTest {
    private val servers = mutableListOf<EmbeddedServer<*, *>>()

    @AfterTest
    fun tearDown() {
        val stops = servers.asReversed().map { server -> runCatching { server.stop(0, 0) } }
        stops.forEach { it.getOrThrow() }
    }

    @Test
    fun `both devices display the same manual safety number and can retrieve it after confirming`() = pairingTest {
        val a = Device("alice", ManualPairingTest.bundle(0x11))
        val b = Device("bob", ManualPairingTest.bundle(0x22))
        val listenerA = listen(a.bundle)
        val listenerB = listen(b.bundle)

        val pairingA = a.beginSuccessfully(listenerB)
        val pairingB = b.beginSuccessfully(listenerA)
        assertEquals(pairingA.safetyNumber, pairingB.safetyNumber)
        assertTrue(Regex("[0-9]{5}( [0-9]{5}){11}").matches(pairingA.safetyNumber))
        assertFalse(pairingA.verifiedViaQr)
        assertFalse(pairingB.verifiedViaQr)

        val pushToA = assertNotNull(listenerA.received.get())
        val pushToB = assertNotNull(listenerB.received.get())
        assertContentEquals(wireBundle(b.bundle), pushToA.bundle)
        assertContentEquals(wireBundle(a.bundle), pushToB.bundle)
        assertNull(pushToA.proof)
        assertNull(pushToB.proof)

        assertEquals(pairingA.safetyNumber, a.confirmAndReadNumber("Bob's device"))
        assertEquals(pairingB.safetyNumber, b.confirmAndReadNumber("Alice's device"))
    }

    @Test
    fun `two addresses serving a third identity leave each device with its own distinct half`() = pairingTest {
        val a = Device("alice", ManualPairingTest.bundle(0x11))
        val b = Device("bob", ManualPairingTest.bundle(0x22))
        val c = ManualPairingTest.bundle(0x33)
        val addressTypedOnA = listen(c)
        val addressTypedOnB = listen(c)

        val numberA = a.beginSuccessfully(addressTypedOnA).safetyNumber
        val numberB = b.beginSuccessfully(addressTypedOnB).safetyNumber

        assertNotEquals(numberA, numberB)
        assertEquals(setOf(halfOf(a.bundle), halfOf(c)), halves(numberA).toSet())
        assertEquals(setOf(halfOf(b.bundle), halfOf(c)), halves(numberB).toSet())
    }

    @Test
    fun `pairing to the local listener is refused before any push`() = pairingTest {
        val device = Device("alice", ManualPairingTest.bundle(0x11))
        val listener = listen(device.bundle)

        val failure = assertIs<Outcome.Error>(device.beginToward(listener))

        assertTrue(failure.message.contains("same identity"), failure.message)
        assertEquals(TransferFailure.GeneralTransferFailure, failure.cause)
        assertNull(listener.received.get())
        assertNull(device.pendingPairing())
    }

    private fun pairingTest(block: suspend () -> Unit) = runBlocking {
        withTimeout(5_000) { block() }
    }

    private class Device(username: String, val bundle: DeviceIdentityBundle) {
        private val fingerprints = HttpFingerprintService(bundle)
        private val trustedDevices = FakeTrustedDevicesRepository()
        private val preferences = SwitchableUser(username)
        private val pendingState = PendingPairingState()
        private val begin = BeginDevicePairing(fingerprints, pendingState, preferences)

        suspend fun beginToward(listener: Listener): Outcome<PendingPairing> =
            begin(BeginDevicePairing.Parameters(host = LOOPBACK, port = listener.port))

        suspend fun beginSuccessfully(listener: Listener): PendingPairing {
            val result = beginToward(listener)
            return assertIs<Outcome.Success<PendingPairing>>(result, result.toString()).value
        }

        suspend fun pendingPairing(): PendingPairing? = pendingState.active(PairingOwner.current(preferences))

        suspend fun confirmAndReadNumber(peerName: String): String? {
            val confirm = ConfirmDevicePairing(trustedDevices, fingerprints, pendingState, preferences)
            assertIs<Outcome.Success<*>>(confirm(ConfirmDevicePairing.Parameters(peerName)))
            return GetStoredSafetyNumber(fingerprints)(trustedDevices.getAll().single())
        }
    }

    private class Listener(val port: Int, val received: AtomicReference<InboundBundle?>)

    private class InboundBundle(val bundle: ByteArray, val proof: String?)

    private suspend fun listen(bundle: DeviceIdentityBundle): Listener {
        val received = AtomicReference<InboundBundle?>()
        val bytes = wireBundle(bundle)
        val server = startServer(
            port = 0,
            tempFilePath = System.getProperty("java.io.tmpdir"),
            getFileFromName = { error("typed-address pairing uses the bundle route") },
            onFileUploaded = { _, _, _ -> error("typed-address pairing uses the bundle route") },
            pairingBundleExchange = PairingBundleExchange(
                localBundle = { bytes },
                validatePeerBundle = { candidate ->
                    runCatching { Json.decodeFromString<DeviceIdentityBundle>(candidate.decodeToString()) }.isSuccess
                },
                onPeerBundle = { peer, proof, _ -> received.compareAndSet(null, InboundBundle(peer, proof)) },
            ),
        )
        servers += server
        server.engineConfig.apply {
            connectors.clear()
            connector {
                host = LOOPBACK
                port = 0
            }
        }
        return Listener(server.startOnEphemeralPort(), received)
    }

    private class HttpFingerprintService(private val own: DeviceIdentityBundle) : FingerprintService {
        override fun digest(bytes: ByteArray): ByteArray = sha256(bytes)

        override fun fingerprintOf(publicKeyBytes: ByteArray): String = digest(publicKeyBytes).toHexString(FINGERPRINT_HEX)

        override suspend fun getOwnDeviceIdentityBundle(): Outcome<DeviceIdentityBundle> = Outcome.Success(own)

        override suspend fun getOwnFingerprint(): Outcome<String> = Outcome.Success(fingerprintOf(own.rsaSpki))

        override suspend fun fetchPeerDeviceIdentityBundle(host: String, port: Int): Outcome<DeviceIdentityBundle> =
            runCatching {
                val bytes = downloadPairingBundle(host, port)
                    ?: return Outcome.Error("peer pairing bundle is unavailable", TransferFailure.PublicKeyFetchFailure)
                Outcome.Success(Json.decodeFromString<DeviceIdentityBundle>(bytes.decodeToString()))
            }.getOrElse { it.toPairingFailure(host, "fetch") }

        override suspend fun pushDeviceIdentityBundle(
            bundle: DeviceIdentityBundle,
            host: String,
            port: Int,
            proofBase64Url: String?,
        ): Outcome<Unit> = runCatching {
            uploadPairingBundle(wireBundle(bundle), host, port, pairingProof = proofBase64Url)
            Outcome.Success(Unit)
        }.getOrElse { it.toPairingFailure(host, "push") }

        override suspend fun fetchPeerFingerprint(host: String, port: Int): Outcome<String> =
            error("typed-address pairing fetches the identity bundle")

        override fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray =
            error("typed-address pairing has no QR proof")

        override fun randomBytes(count: Int): ByteArray = error("typed-address pairing has no nonce")
    }

    private companion object {
        const val LOOPBACK = "127.0.0.1"
        val FINGERPRINT_HEX = HexFormat {
            upperCase = true
            bytes.byteSeparator = ":"
        }

        fun wireBundle(bundle: DeviceIdentityBundle): ByteArray = Json.encodeToString(bundle).encodeToByteArray()

        fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        fun halves(number: String): List<String> = number.split(' ').chunked(6).map { it.joinToString(" ") }

        fun halfOf(bundle: DeviceIdentityBundle): String {
            val digest = bundle.digest(::sha256)
            return halves(SafetyNumber.between(digest, digest, ::sha256)).first()
        }

        fun Throwable.toPairingFailure(host: String, operation: String): Outcome.Error = when (this) {
            is CancellationException -> throw this
            is ConnectException, is SocketTimeoutException ->
                Outcome.Error("peer unreachable: ${message}", TransferFailure.PeerUnreachable(host))
            else -> Outcome.Error("failed to $operation pairing bundle: $message", TransferFailure.GeneralTransferFailure)
        }
    }
}
