package ai.passman.platform.transfer

import ai.passman.domain.connectivity.model.PairingSecurity
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.service.ProbeResult
import com.k2k.test.tls.K2kClientTls
import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import javax.net.ssl.SSLHandshakeException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The mapping from "what the transport did" to "what resolution should do next".
 *
 * Driven through the [SyncNetwork] seam rather than a socket. The distinctions here are the whole
 * point of the type: collapsing them into reachable/unreachable is what would make a live peer look
 * absent, or make a local policy refusal look like a network problem and burn the retry budget on it.
 */
class TlsPeerProbeTest {

    private val device = TrustedDevice(
        name = "peer",
        fingerprint = "AA:BB",
        lastHost = "10.0.0.4",
        pairingSecurity = PairingSecurity.SignedHybridRequired,
    )

    @Test
    fun `bytes over a pinned channel confirm the peer`() = runBlocking {
        val probe = probe(network = answering { ByteArray(4) })

        assertEquals(ProbeResult.PeerConfirmed, probe.probe(device, "10.0.0.4", 1_000))
    }

    /**
     * k2k maps every non-200 to null, including the 403 the server returns for a pairing awaiting
     * re-verification. The handshake still completed, so the pin matched and this *is* the peer.
     */
    @Test
    fun `a non 200 over a completed handshake still confirms the peer is present`() = runBlocking {
        val probe = probe(network = answering { null })

        assertEquals(ProbeResult.PeerPresentNoKey, probe.probe(device, "10.0.0.4", 1_000))
    }

    @Test
    fun `a refused pin is an answer rather than an absence`() = runBlocking {
        val probe = probe(network = failing { SSLHandshakeException("pin mismatch") })

        assertEquals(ProbeResult.NotPeer, probe.probe(device, "10.0.0.4", 1_000))
    }

    @Test
    fun `the ordinary transport failures are unreachable`() = runBlocking {
        for (failure in listOf(ConnectException(), SocketTimeoutException(), NoRouteToHostException())) {
            val probe = probe(network = failing { failure })
            assertEquals<ProbeResult>(
                ProbeResult.Unreachable,
                probe.probe(device, "10.0.0.4", 1_000),
                "${failure::class.simpleName} means nobody answered",
            )
        }
    }

    /**
     * The mapping has to be total. k2k rethrows transport failures unchanged, so an unlisted IO or
     * TLS error would otherwise escape the probe and propagate out of the sync flow, which has no
     * catch downstream.
     */
    @Test
    fun `an unmapped failure is unreachable rather than escaping`() = runBlocking {
        val probe = probe(network = failing { IOException("something else entirely") })

        assertEquals(ProbeResult.Unreachable, probe.probe(device, "10.0.0.4", 1_000))
    }

    /** A timeout is the mechanism, so it must not read as a cancelled caller. */
    @Test
    fun `exceeding the timeout is unreachable`() = runBlocking {
        val probe = probe(
            network = object : ProbeNetwork() {
                override suspend fun answer(): ByteArray? {
                    delay(10_000)
                    return ByteArray(4)
                }
            },
        )

        assertEquals(ProbeResult.Unreachable, probe.probe(device, "10.0.0.4", 50))
    }

    /** But a genuinely cancelled caller must still unwind. */
    @Test
    fun `a cancelled caller is not swallowed`() {
        val probe = probe(network = failing { CancellationException("caller went away") })

        assertFailsWith<CancellationException> {
            runBlocking { probe.probe(device, "10.0.0.4", 1_000) }
        }
    }

    /**
     * No TLS material means no probe is possible for this device at all — the pairing is awaiting
     * re-verification, or the session keystore is unavailable. Reporting that as unreachable would
     * blame the network for a local decision and then spend the whole budget waiting on it.
     */
    @Test
    fun `a device with no tls material is refused without touching the network`() = runBlocking {
        val network = answering { ByteArray(4) }
        val probe = TlsPeerProbe(tls = { null }, network = network)

        assertEquals(ProbeResult.Refused, probe.probe(device, "10.0.0.4", 1_000))
        assertTrue(network.calls == 0, "a refusal must not dial")
    }

    // ------------------------------------------------------------------ construction

    private fun probe(network: ProbeNetwork) = TlsPeerProbe(
        tls = { RECORDED_TLS },
        network = network,
    )

    private fun answering(body: () -> ByteArray?) = object : ProbeNetwork() {
        override suspend fun answer(): ByteArray? = body()
    }

    private fun failing(body: () -> Throwable) = object : ProbeNetwork() {
        override suspend fun answer(): ByteArray? = throw body()
    }

    /** Only `downloadFile` is reachable from a probe; the rest are a programming error here. */
    private abstract class ProbeNetwork : SyncNetwork {
        var calls = 0
            private set

        abstract suspend fun answer(): ByteArray?

        override suspend fun downloadFile(name: String, host: String, port: Int, tls: K2kClientTls): ByteArray? {
            calls++
            return answer()
        }

        override suspend fun uploadFile(
            bytes: ByteArray,
            fileName: String,
            host: String,
            port: Int,
            path: String?,
            tls: K2kClientTls,
        ) = error("a probe never uploads")

        override suspend fun requestSyncPull(
            kind: String,
            clientKey: ByteArray,
            host: String,
            port: Int,
            tls: K2kClientTls,
        ): ByteArray? = error("a probe never pulls")
    }

    private companion object {
        /** Never used for a real handshake here; the fake network ignores it. */
        val RECORDED_TLS: K2kClientTls = K2kClientTls(
            java.security.KeyStore.getInstance("PKCS12").apply { load(null, CharArray(0)) },
            CharArray(0),
            "alias",
            setOf("pin"),
        )
    }
}
