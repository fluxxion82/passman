package ai.passman.viewmodel.pgp.keys

import ai.passman.logging.KLogger
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.ChangePgpKeyPassword
import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.viewmodel.base.BaseViewModel
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.PgpChangePasswordNavigation

import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

class ChangePasswordViewModel(
    val keyId: Long,
    private val getPgpKey: GetPgpKey,
    private val changePassword: ChangePgpKeyPassword,
): BaseViewModel() {
    val navigation = Channel<PgpChangePasswordNavigation>(Channel.RENDEZVOUS)
    val userMessages = Channel<String>(Channel.BUFFERED)

    val oldPasswordState = MutableStateFlow("")
    val newPasswordState = MutableStateFlow("")

    val pgpKey = MutableStateFlow<PgpKeyPair?>(null)

    /** A second tap re-runs the change with an old passphrase the ring no longer has. */
    val isSaving = MutableStateFlow(false)

    init {
        viewModelScope.launch {
            pgpKey.emit(getPgpKey(keyId))
        }
    }

    fun onOldPasswordChange(password: String) {
        viewModelScope.launch {
            oldPasswordState.emit(password)
        }
    }

    fun onNewPasswordChange(password: String) {
        viewModelScope.launch {
            newPasswordState.emit(password)
        }
    }

    fun onActionClick() {
        if (isSaving.value) return
        isSaving.value = true
        viewModelScope.launch {
            val key = pgpKey.value ?: run {
                isSaving.value = false
                return@launch
            }
            val outcome = changePassword(
                ChangePgpKeyPassword.ChangePgpKeyPasswordRequest(
                    keyPair = key,
                    newPassword = newPasswordState.value,
                    oldPassword = oldPasswordState.value,
                )
            )

            when (outcome) {
                // Flag stays up on success: Back is on its way and the old passphrase is spent.
                is Outcome.Success -> navigation.send(Back)
                is Outcome.Error -> {
                    isSaving.value = false
                    KLogger.e { "passphrase change refused: ${outcome.message}" }
                    // A damaged ring reaches BouncyCastle as the same WrongPassword a typo does.
                    userMessages.send(
                        if (outcome.cause == PgpFailure.WrongPassword) {
                            "That passphrase did not unlock this key — the password was not changed"
                        } else {
                            "Couldn't change the password: ${outcome.message}"
                        }
                    )
                }
            }
        }
    }
}
