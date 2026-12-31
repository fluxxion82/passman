package ai.passman.domain.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.model.OlderVaultCopies
import ai.passman.domain.settings.repository.OlderVaultCopiesRepository

class ListOlderVaultCopies(private val repository: OlderVaultCopiesRepository) {
    suspend operator fun invoke(): Outcome<OlderVaultCopies> = repository.list()
}
