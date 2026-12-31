package ai.passman.domain.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.model.PortableVaultUpgradeProposal
import ai.passman.domain.settings.repository.PortableVaultRepository

/** A deliberate opt-in upgrade; it is never called while merely opening Settings. */
class UpgradePortableVaultRecovery(private val repository: PortableVaultRepository) {
    suspend fun propose(): Outcome<PortableVaultUpgradeProposal> = repository.proposeUpgrade()

    suspend fun commit(proposal: PortableVaultUpgradeProposal): Outcome<Unit> = repository.commitUpgrade(proposal)
}
