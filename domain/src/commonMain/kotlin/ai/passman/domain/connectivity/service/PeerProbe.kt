package ai.passman.domain.connectivity.service

import ai.passman.domain.connectivity.model.TrustedDevice

/**
 * What one address had to say when asked whether the peer is there.
 *
 * Five outcomes rather than reachable/unreachable, because resolution has to do different things
 * with them: two mean *this is the peer*, one means *somebody else is here*, one means *try again
 * shortly*, and one means *stop resolving altogether*.
 */
sealed interface ProbeResult {
    /** Bytes came back over a pin-verified channel. The peer is at this address. */
    data object PeerConfirmed : ProbeResult

    /**
     * The TLS handshake completed — so the SPKI pin matched and it *is* the peer — but the request
     * itself did not return 200.
     *
     * Still a confirmed address for resolution. Not hypothetical either: k2k's client maps **any**
     * non-200 to `null` rather than an exception, and the server refuses the public-key route
     * outright for a pairing awaiting re-verification. Folding this into [Unreachable] would score a
     * live, pin-verified peer as absent and keep probing past it.
     */
    data object PeerPresentNoKey : ProbeResult

    /**
     * Something answered and proved it is **not** this peer — the pinned handshake failed.
     *
     * An answer, not an absence, so the address is dropped for the rest of the session rather than
     * retried. Same doctrine the push path already applies to a refused handshake.
     */
    data object NotPeer : ProbeResult

    /**
     * Nothing answered: refused, timed out, or no route.
     *
     * Keep it — the peer may simply not have tapped Sync yet, which is the ordinary case this whole
     * retry budget exists for.
     */
    data object Unreachable : ProbeResult

    /**
     * This device cannot probe at all, for any address.
     *
     * No TLS material could be built — the pairing is awaiting re-verification, or the session
     * keystore is unavailable. Distinct from [Unreachable] because no amount of retrying or address
     * guessing fixes it, and reporting it as an absent peer would blame the network for a local
     * policy decision and then burn the whole budget waiting.
     */
    data object Refused : ProbeResult
}

/**
 * Asks whether [device] is reachable at [host], without moving any vault data.
 *
 * A probe is safe to point at an address that may not be the peer: every connection is mutual TLS
 * pinned to the device's own SPKI, so a wrong address fails the handshake rather than talking to a
 * stranger. That is what makes trying several addresses acceptable at all.
 */
interface PeerProbe {
    suspend fun probe(device: TrustedDevice, host: String, timeoutMs: Long): ProbeResult
}
