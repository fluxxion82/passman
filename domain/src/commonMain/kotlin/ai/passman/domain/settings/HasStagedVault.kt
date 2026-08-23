package ai.passman.domain.settings

import ai.passman.domain.base.Usecase
import ai.passman.domain.settings.repository.TransferRepository

/**
 * Is there an inbound vault waiting for the user to choose Merge, Overwrite or Delete?
 *
 * The reconcile prompt used to be reachable only through `TransferEvent.PassFileReceived`, which is
 * published on a channel with no replay that only the Transfer screen collects while it is composed.
 * Anything that staged a vault at another moment therefore staged it for nobody: a Sync push (Sync
 * runs from Settings, so that screen is never open), and a reconcile the idle lock interrupted, which
 * leaves its capture behind under a name no event will ever be emitted for again.
 *
 * The staged file is the durable record of that pending decision. This asks for it, so a screen can
 * offer the prompt on open rather than only on the announcement it may well have missed.
 */
class HasStagedVault(
    private val transferRepository: TransferRepository,
): Usecase<Unit, Boolean> {
    override suspend fun invoke(param: Unit): Boolean = transferRepository.hasStagedVault()
}
