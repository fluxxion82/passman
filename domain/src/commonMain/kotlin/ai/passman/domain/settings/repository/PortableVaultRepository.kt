package ai.passman.domain.settings.repository

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.PortableVaultUpgradeProposal

/** Explicit access to the recovery material for the currently logged-in profile. */
interface PortableVaultRepository {
    suspend fun getAccess(): Outcome<PortableVaultAccess>

    suspend fun proposeUpgrade(): Outcome<PortableVaultUpgradeProposal>
    suspend fun commitUpgrade(proposal: PortableVaultUpgradeProposal): Outcome<Unit>
}
