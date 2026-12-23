package ai.passman.viewmodel.pgp.keys

import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.ModifySubKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.SubKeyAction
import ai.passman.viewmodel.base.BaseViewModel
import ai.passman.viewmodel.pgp.launchPgpSubmission
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.PgpAddUserIdNavigation
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

abstract class PgpKeyEditViewModel(keyId: Long, getPgpKey: GetPgpKey) : BaseViewModel() {
    val navigation = Channel<PgpAddUserIdNavigation>(Channel.BUFFERED)
    val passwordState = MutableStateFlow("")
    val pgpKey = MutableStateFlow<PgpKeyPair?>(null)
    val isLoading = MutableStateFlow(false)
    val isError = MutableStateFlow(false)
    val errorMessage = MutableStateFlow("")

    init {
        viewModelScope.launch {
            val key = catchingCancellable { getPgpKey(keyId) }.getOrNull()
            pgpKey.value = key
            if (key == null) setError("This key could not be found")
        }
    }

    protected fun setError(message: String) {
        errorMessage.value = message
        isError.value = message.isNotBlank()
    }

    fun onPasswordChange(password: String) {
        passwordState.value = password
        setError("")
    }

    protected fun submit(fallback: String, edit: suspend (PgpKeyPair) -> Outcome<Unit>) {
        launchPgpSubmission(isLoading) {
            setError("")
            val key = pgpKey.value ?: return@launchPgpSubmission setError("This key could not be found")
            val outcome = catchingCancellable { edit(key) }.getOrElse {
                return@launchPgpSubmission setError(fallback)
            }
            when (outcome) {
                is Outcome.Success -> navigation.send(Back)
                is Outcome.Error -> setError(outcome.message.ifBlank { fallback })
            }
        }
    }
}

class ModifyPgpSubkeyViewModel(
    val keyId: Long,
    val subkeyId: String,
    val action: SubKeyAction,
    getPgpKey: GetPgpKey,
    private val modifySubKey: ModifySubKey,
) : PgpKeyEditViewModel(keyId, getPgpKey) {
    fun onActionClick() {
        submit("Could not update this subkey") { key ->
            modifySubKey(
                ModifySubKey.ModifySubkeyRequest(
                    keyPair = key,
                    password = passwordState.value,
                    subKeyId = subkeyId,
                    action = action,
                )
            )
        }
    }
}
