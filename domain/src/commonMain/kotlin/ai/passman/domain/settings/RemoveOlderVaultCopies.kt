package ai.passman.domain.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.model.OlderVaultCopies
import ai.passman.domain.settings.model.OlderVaultCopy
import ai.passman.domain.settings.repository.OlderVaultCopiesRepository
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.receiveAsFlow

class RemoveOlderVaultCopies(
    private val repository: OlderVaultCopiesRepository,
    private val interruptions: ObserveVaultCopyRemovalInterruptions,
) {
    suspend operator fun invoke(review: OlderVaultCopies, chosen: Set<String>): Outcome<List<OlderVaultCopy>> =
        try {
            repository.remove(review, chosen)
        } catch (cancelled: CancellationException) {
            interruptions.report()
            throw cancelled
        }
}

class ObserveVaultCopyRemovalInterruptions {
    private val messages = Channel<String>(Channel.BUFFERED)

    internal fun report() {
        messages.trySend("Removing copies was interrupted. Check the list again.")
    }

    operator fun invoke() = messages.receiveAsFlow()
}
