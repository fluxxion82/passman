package ai.passman.domain.settings

import ai.passman.domain.base.Usecase
import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.settings.repository.SyncSessionLease
import ai.passman.domain.settings.repository.TransferRepository

/** The Transfer screen's own hold: explicitly peerless, since Receive has no inbound route. */
class HoldReceiveServer(
    val service: TransferRepository,
): Usecase<Unit, SyncSessionLease> {
    override suspend fun invoke(param: Unit): SyncSessionLease =
        service.startTransferServer(SyncOps.RECEIVE, peerFingerprint = null)
}
