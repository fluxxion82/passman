package ai.passman.viewmodel.pgp.keys

import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.DeletePgpKey
import ai.passman.viewmodel.base.BaseViewModel
import ai.passman.viewmodel.pgp.launchPgpSubmission
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.DeleteSuccess
import ai.passman.viewvo.navigation.PgpDeleteKeyNavigation
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

class DeleteKeyViewModel(
    private val keyId: Long,
    private val deletePgpKey: DeletePgpKey,
): BaseViewModel() {
    val navigation = Channel<PgpDeleteKeyNavigation>(Channel.BUFFERED)
    val isLoading = MutableStateFlow(false)
    val isError = MutableStateFlow(false)
    val errorMessage = MutableStateFlow("")

    fun onConfirmDeleteClick() {
        launchPgpSubmission(isLoading) {
            isError.value = false
            errorMessage.value = ""
            val outcome = catchingCancellable { deletePgpKey(keyId) }.getOrNull()
            if (outcome is Outcome.Success) {
                navigation.send(DeleteSuccess)
            } else {
                errorMessage.value = (outcome as? Outcome.Error)?.message.orEmpty()
                    .ifBlank { "Could not delete the PGP key." }
                isError.value = true
            }
        }
    }

    fun onCancelClick() {
        if (isLoading.value) return
        viewModelScope.launch {
            navigation.send(Back)
        }
    }
}
