package ai.passman.platform.transfer

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.SyncPorts
import ai.passman.domain.connectivity.model.TrustedDevice

interface PgpTransferService {
    /**
     * Send to [device], the record the sync-target chooser handed the session — see
     * [PasswordTransferService.transferDatabaseBytes] for why the record travels rather than its
     * address.
     */
    suspend fun transferPgpBundle(
        decryptedBundleBytes: ByteArray,
        fileName: String,
        device: TrustedDevice,
        port: Int = SyncPorts.DATA,
    ): Outcome<Unit>

    /** Pull [device]'s PGP bundle DECRYPTED (post-quantum v3 on the wire). */
    suspend fun pullPgpBundle(
        device: TrustedDevice,
        port: Int = SyncPorts.DATA,
    ): Outcome<ByteArray>
}
