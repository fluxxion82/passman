package ai.passman.domain.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.model.PortableVaultUpgradeProposal
import ai.passman.domain.settings.repository.PortableVaultRepository
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext

/** A deliberate opt-in upgrade; it is never called while merely opening Settings. */
class UpgradePortableVaultRecovery(
    private val repository: PortableVaultRepository,
    private val messages: ObserveVaultMessages,
) {
    suspend fun propose(): Outcome<PortableVaultUpgradeProposal> = repository.proposeUpgrade()

    suspend fun commit(proposal: PortableVaultUpgradeProposal): Outcome<Unit> {
        val caller = currentCoroutineContext()
        // The confirmed write can outlive Settings. Keep its actual result even if the screen is cleared.
        return withContext(NonCancellable) {
            val outcome = repository.commitUpgrade(proposal)
            if (!caller.isActive) messages.upgradeFinished(outcome is Outcome.Success)
            outcome
        }
    }
}
