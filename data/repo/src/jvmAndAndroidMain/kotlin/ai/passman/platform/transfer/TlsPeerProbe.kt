package ai.passman.platform.transfer

import ai.passman.domain.connectivity.model.SyncPorts
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.service.PeerProbe
import ai.passman.domain.connectivity.service.ProbeResult
import ai.passman.repo.tls.SyncTlsProvider
import com.k2k.test.tls.K2kClientTls
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import javax.net.ssl.SSLHandshakeException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout

/**
 * Asks an address whether the peer is there, over the same pinned mTLS a real sync would use.
 *
 * The request is a public-key download, chosen because the data server already authorizes that route
 * for every syncable pairing — so a probe needs no new server surface and moves no vault data. What
 * it actually tests is the handshake: the SPKI pin either matches or it does not.
 *
 * @param tls how to build client TLS for a device. Null means this device cannot be probed at all.
 */
class TlsPeerProbe(
    private val tls: suspend (TrustedDevice) -> K2kClientTls?,
    private val network: SyncNetwork,
) : PeerProbe {

    constructor(syncTlsProvider: SyncTlsProvider, network: SyncNetwork = SyncNetwork.K2k) : this(
        tls = { syncTlsProvider.clientTls(it) },
        network = network,
    )

    override suspend fun probe(device: TrustedDevice, host: String, timeoutMs: Long): ProbeResult {
        // Null has two causes and neither is about this address: the pairing is awaiting
        // re-verification, or the session keystore is unavailable. Both mean no address can be
        // probed for this device, so reporting Unreachable would blame the network for a local
        // decision and then spend the whole retry budget on it.
        val clientTls = tls(device) ?: return ProbeResult.Refused

        return try {
            // `withTimeout`, not `withTimeoutOrNull`: k2k returns null for any non-200, so the
            // "or null" form would collapse a timeout and a live-but-refusing peer into one value -
            // which is exactly the distinction this class exists to make.
            val body = withTimeout(timeoutMs) {
                network.downloadFile(PUBLIC_KEY, host, DATA_PORT, tls = clientTls)
            }
            if (body != null) ProbeResult.PeerConfirmed else ProbeResult.PeerPresentNoKey
        } catch (timeout: TimeoutCancellationException) {
            // Caught before CancellationException below, which it extends. The other order makes
            // every timeout propagate as a cancellation and kill the session.
            ProbeResult.Unreachable
        } catch (cancellation: CancellationException) {
            throw cancellation
        } catch (handshake: SSLHandshakeException) {
            // Somebody is there and proved they are not this peer. An answer, not an absence.
            ProbeResult.NotPeer
        } catch (unreachable: ConnectException) {
            ProbeResult.Unreachable
        } catch (unreachable: SocketTimeoutException) {
            ProbeResult.Unreachable
        } catch (unreachable: NoRouteToHostException) {
            ProbeResult.Unreachable
        } catch (other: Throwable) {
            // Total on purpose. k2k rethrows transport failures unchanged, so an unlisted IO or TLS
            // error would otherwise escape into the sync flow, which has no catch downstream.
            ProbeResult.Unreachable
        }
    }

    private companion object {
        const val PUBLIC_KEY = "publicKey"

        /** The TLS data port; the plaintext pairing listener is not involved in a probe. */
        const val DATA_PORT = SyncPorts.DATA
    }
}
