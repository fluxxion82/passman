package ai.passman.domain.settings.repository

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.settings.model.LocalAddress
import ai.passman.domain.settings.model.ReconcileAction
import kotlinx.coroutines.flow.StateFlow

interface SyncSessionLease {
    val peerHandshakeComplete: StateFlow<Boolean>

    /**
     * Drop the inbound vault this lease's own peer staged, if the sync that just completed already
     * carries every row in it. Passwords leases only; anything else is a no-op.
     */
    suspend fun dropRedundantStagedVault()

    /** Idempotent, and safe to call from an already-cancelled coroutine. */
    suspend fun release()
}

interface TransferRepository {
    /** Uncancellable once minted. A null [peerFingerprint] is credited by nothing - see [SyncOps.RECEIVE]. */
    suspend fun startTransferServer(artifact: String, peerFingerprint: String?): SyncSessionLease
    suspend fun isTransferServerRunning(): Boolean

    /**
     * Open/close the plaintext pairing listener (separate port from the TLS-only data server).
     * It serves the legacy RSA public key and the bounded public pairing-bundle exchange so a
     * not-yet-paired peer can compare identities during the explicit ceremony. Open it while the
     * pairing UI is visible; close it when the user leaves. No vault data crosses this listener.
     */
    suspend fun startPairingServer()
    suspend fun stopPairingServer()
    suspend fun getIpAddress(): String

    /**
     * Every address a peer might reach this device on, best guess first — the list [getIpAddress]
     * takes its single answer from. Each is labelled with its interface so a screen can show
     * `192.168.4.22 (en0)` and offer the rest. Empty when the host has no usable IPv4 address.
     */
    suspend fun getLocalAddresses(): List<LocalAddress>
    suspend fun executeReconcileAction(reconcileAction: ReconcileAction): Outcome<Unit>

    /**
     * True when a staged inbound vault is waiting for [executeReconcileAction] to consume it.
     *
     * Answers exactly the question that action asks itself: a file this device staged, under a name
     * the action recognises, with a local vault to reconcile it against. A partial upload does not
     * count - the action skips those - and neither does a staged file with no vault beside it, which
     * every action would walk past while reporting Success.
     */
    suspend fun hasStagedVault(): Boolean
}
