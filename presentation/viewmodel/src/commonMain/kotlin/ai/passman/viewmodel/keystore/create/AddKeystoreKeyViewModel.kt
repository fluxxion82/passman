package ai.passman.viewmodel.keystore.create

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.AddKeystoreKey
import ai.passman.domain.keystore.GetKeystore
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.password.AddPassword
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.logging.KLogger
import ai.passman.viewmodel.credential.CredentialPrompt
import ai.passman.viewmodel.credential.CredentialSubmission
import ai.passman.viewmodel.credential.PasswordProvenance
import ai.passman.viewmodel.credential.SubmittedCredential
import ai.passman.viewmodel.passphrase.PasswordViewModel
import ai.passman.viewvo.navigation.AddKeyStorKeyNavigation
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.ErrorCreation
import ai.passman.viewvo.navigation.SuccessCreation
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class AddKeystoreKeyViewModel(
    val keystorePath: String,
    val keystoreName: String,
    private val getKeystore: GetKeystore,
    private val addKeystoreKey: AddKeystoreKey,
    addPassword: AddPassword,
    copyToClipboard: CopyToClipboard,
) : PasswordViewModel() {
    private val submission = CredentialSubmission(addPassword, copyToClipboard)
    private val provenance = PasswordProvenance()
    private val unknownAddition = ErrorCreation("The key may or may not have been added, so check the keystore's key list.")
    val credentialPrompt = submission.prompt
    val copyFailed = submission.copyFailed
    val navigation = Channel<AddKeyStorKeyNavigation>(Channel.RENDEZVOUS)

    private val keyStorePath = MutableStateFlow("")
    val keyStoreName = MutableStateFlow("")

    val keyStoreType = MutableStateFlow(KeyStoreType.PKCS12)
    val keyAlias = MutableStateFlow("")
    val keyAlgorithm = MutableStateFlow(KeystoreKeyAlgorithm.RSA)
    val keyPassword = password
    val keystorePassword = MutableStateFlow("")

    val isSavePassToListChecked = MutableStateFlow(false)

    /** Stays set once the key exists, including while the user keeps an unconfirmed password. */
    val isLoading = MutableStateFlow(false)

    init {
        KLogger.d {
            "keystore path: $keystorePath"
        }
        viewModelScope.launch {
            keyStorePath.emit(keystorePath)

            getKeystore(GetKeystore.GetKeystoreRequest(keystorePath, keystoreName)).collect { lookup ->
                when (lookup) {
                    is KeystoreLookup.Found -> {
                        KLogger.d {
                            "init keystore found: ${lookup.keystore.name}"
                        }

                        keyStoreType.emit(lookup.keystore.type)
                        keyStoreName.emit(lookup.keystore.name)
                    }
                    // A lookup update must not interrupt addition or discard a password awaiting acknowledgement.
                    KeystoreLookup.Absent -> {
                        if (!isLoading.value && credentialPrompt.value == null) navigation.send(Back)
                    }
                    // Still there for all we know, so say why the form is not filling in rather
                    // than dropping the user out of the screen they asked for.
                    KeystoreLookup.Unavailable ->
                        navigation.send(ErrorCreation(message = "the keystore could not be read"))
                }
            }
        }
    }

    fun onKeyAliasChanged(alias: String) {
        keyAlias.value = alias
    }

    fun onKeyPasswordChanged(keyPass: String) {
        provenance.onTyped(keyPassword.value, keyPass)
        keyPassword.value = keyPass
    }

    fun onSavePasswordClicked(isChecked: Boolean) {
        isSavePassToListChecked.value = isChecked
    }

    fun onKeyAlgorithmPicked(keyAlgorithm: KeystoreKeyAlgorithm) {
        this.keyAlgorithm.value = keyAlgorithm
    }

    fun onKeystorePasswordChanged(keyStorePassword: String) {
        keystorePassword.value = keyStorePassword
    }

    fun confirmCredentialPrompt(prompt: CredentialPrompt) = submission.confirm(prompt)

    fun cancelCredentialPrompt() = submission.cancel()

    fun copyCredential(value: String) = submission.copy(viewModelScope, value)

    fun snackbarMessage(error: ErrorCreation): String =
        if (error === unknownAddition) error.message else "Error adding key: ${error.message}"

    @OptIn(DelicateCoroutinesApi::class)
    fun onAddKeyClick() {
        if (isLoading.value || credentialPrompt.value != null || submission.cleared) return
        val alias = keyAlias.value
        val value = keyPassword.value
        val request = AddKeystoreKey.UpdateKeystoreRequest(
            keystorePath = keystorePath,
            keystoreName = keyStoreName.value,
            keystorePassword = keystorePassword.value,
            newKeyAlias = alias,
            newKeyPassword = value,
            newKeyAlgo = keyAlgorithm.value,
        )
        val entry = if (isSavePassToListChecked.value) {
            AddPassword.EntryData(
                entryName = "${request.keystoreName}: $alias",
                userName = alias,
                password = value,
                website = "",
                notes = "",
            )
        } else null
        val credentials = listOf(SubmittedCredential("Key password", value, provenance.isGenerated(value), entry))
        submission.start(credentials) {
            isLoading.value = true
            viewModelScope.launch(start = CoroutineStart.ATOMIC) {
                if (!isActive) {
                    isLoading.value = false
                    return@launch
                }
                addKey(request, credentials)
            }
        }
    }

    private suspend fun addKey(request: AddKeystoreKey.UpdateKeystoreRequest, credentials: List<SubmittedCredential>) {
        // Notifying observers can throw after the keystore has already been updated.
        val outcome = runCatching { addKeystoreKey(request) }.getOrNull()
        if (submission.cleared) return
        when (outcome) {
            is Outcome.Success -> submission.saveAfterPublication(credentials, "The key was added.") {
                navigate(SuccessCreation)
            }
            is Outcome.Error -> {
                isLoading.value = false
                navigate(ErrorCreation(outcome.message))
            }
            null -> {
                isLoading.value = false
                if (credentials.single().entry == null) {
                    navigate(unknownAddition)
                } else {
                    submission.showUnconfirmed(credentials, unknownAddition.message, saveAttempted = false)
                }
            }
        }
    }

    private fun navigate(event: AddKeyStorKeyNavigation) {
        viewModelScope.launch { navigation.send(event) }
    }

    override fun onCleared() {
        submission.clear()
        provenance.clear()
        keyPassword.value = ""
        keystorePassword.value = ""
        super.onCleared()
    }
}
