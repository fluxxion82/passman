package ai.passman.domain.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.model.OlderVaultCopies
import ai.passman.domain.settings.model.OlderVaultCopy
import ai.passman.domain.settings.repository.OlderVaultCopiesRepository
import kotlin.coroutines.cancellation.CancellationException

class RemoveOlderVaultCopies(
    private val repository: OlderVaultCopiesRepository,
    private val messages: ObserveVaultMessages,
) {
    suspend operator fun invoke(review: OlderVaultCopies, chosen: Set<String>): Outcome<List<OlderVaultCopy>> =
        try {
            repository.remove(review, chosen)
        } catch (cancelled: CancellationException) {
            messages.removalInterrupted(review.username)
            throw cancelled
        }
}
