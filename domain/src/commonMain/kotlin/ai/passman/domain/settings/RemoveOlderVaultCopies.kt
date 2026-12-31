package ai.passman.domain.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.model.OlderVaultCopies
import ai.passman.domain.settings.model.OlderVaultCopy
import ai.passman.domain.settings.repository.OlderVaultCopiesRepository

class RemoveOlderVaultCopies(private val repository: OlderVaultCopiesRepository) {
    suspend operator fun invoke(review: OlderVaultCopies): Outcome<List<OlderVaultCopy>> = repository.remove(review)
}
