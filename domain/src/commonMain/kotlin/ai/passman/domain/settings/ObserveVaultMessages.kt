package ai.passman.domain.settings

import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.receiveAsFlow

class ObserveVaultMessages {
    private val messages = Channel<String>(Channel.BUFFERED)

    internal fun removalInterrupted() {
        messages.trySend("Removing copies was interrupted. Check the list again.")
    }

    internal fun upgradeFinished(success: Boolean) {
        messages.trySend(if (success) UPGRADE_SUCCEEDED else UNFINISHED_UPGRADE)
    }

    operator fun invoke() = messages.receiveAsFlow()

    companion object {
        const val UPGRADE_SUCCEEDED = "Recovery phrase upgraded."
        const val UNFINISHED_UPGRADE =
            "The recovery phrase upgrade did not finish. Open Portable Vault Recovery to check."
    }
}
