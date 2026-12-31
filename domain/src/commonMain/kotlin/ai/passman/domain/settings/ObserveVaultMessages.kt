package ai.passman.domain.settings

import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.receiveAsFlow

class ObserveVaultMessages {
    private val messages = Channel<String>(Channel.UNLIMITED)

    internal fun removalInterrupted(username: String) {
        messages.trySend("Removing copies for $username was interrupted. Check the list again.")
    }

    internal fun upgradeFinished(username: String, success: Boolean) {
        val message = if (success) {
            "Recovery phrase upgraded for $username."
        } else {
            "The recovery phrase upgrade for $username did not finish. Open Portable Vault Recovery to check."
        }
        messages.trySend(message)
    }

    operator fun invoke() = messages.receiveAsFlow()
}
