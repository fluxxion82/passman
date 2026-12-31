package ai.passman.domain.settings.repository

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.model.OlderVaultCopies
import ai.passman.domain.settings.model.OlderVaultCopy

interface OlderVaultCopiesRepository {
    suspend fun list(): Outcome<OlderVaultCopies>
    suspend fun remove(review: OlderVaultCopies, chosen: Set<String>): Outcome<List<OlderVaultCopy>>
}
