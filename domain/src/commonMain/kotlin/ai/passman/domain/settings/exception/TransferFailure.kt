package ai.passman.domain.settings.exception

import ai.passman.domain.exception.Failure

sealed class TransferFailure {
    data object PublicKeyFetchFailure: Failure.FeatureFailure()
    data object GeneralTransferFailure: Failure.FeatureFailure()
    data object PartialReconciliation: Failure.FeatureFailure()
    data class PeerUnreachable(val host: String): Failure.FeatureFailure()
    data object NoSavedAddress: Failure.FeatureFailure()
    /** [deviceName] shares its fingerprint with the pairings in [otherNames]. */
    data class DuplicatePairing(val deviceName: String, val otherNames: List<String>): Failure.FeatureFailure()
    data class FingerprintMismatch(
        val host: String,
        val deviceName: String,
        val expected: String,
        val actual: String,
    ): Failure.FeatureFailure()
    /**
     * The shared 60s window ran out before the session finished. [reachedPeer] distinguishes two
     * situations a flat "timed out" would conflate: `false` means we never even landed a push on
     * [host] (every attempt was `PeerUnreachable`); `true` means the push succeeded — proof the
     * peer's server was up and our vault may already be sitting on it — and it was the *pull*
     * retries that ran out the clock instead. Defaults to `false` so existing "never reached"
     * call sites don't have to name the parameter. See `SyncPasswords.runSyncSession` and
     * `friendlyMessage`, both of which branch on this rather than always reporting "did not enter
     * sync mode" — that sentence is false in the `true` case and is also what the sync activity
     * log persists as `detail`, so getting it wrong there makes it a permanent false record.
     */
    data class PeerSyncTimeout(val host: String, val reachedPeer: Boolean = false): Failure.FeatureFailure()
    /**
     * Every address stored for this device belongs to a network this device is not on, and nothing
     * turned up on the one it is.
     *
     * Distinct from [PeerSyncTimeout] because the honest advice differs: a timeout means "tap Sync on
     * the other device", while this means "the two devices are not on the same network at all", and
     * telling someone to tap Sync on a laptop that is three networks away wastes their minute. It
     * also arrives in about eight seconds rather than sixty, because there is nothing left to wait
     * for once no candidate is even plausible.
     *
     * Carries the device *name*, not a host: the addresses involved are precisely the ones the peer
     * no longer holds, so naming one would point the user at a number that means nothing.
     */
    data class PeerNotOnNetwork(val deviceName: String): Failure.FeatureFailure()
    /** All [addressCount] stored addresses answered and refused the pinned handshake. */
    data class PeerRefusedHandshake(val deviceName: String, val addressCount: Int): Failure.FeatureFailure()
    data object SyncCancelled: Failure.FeatureFailure()
}
