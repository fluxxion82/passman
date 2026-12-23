package ai.passman.viewmodel.keystore.create

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.CreateKeyStore
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.password.AddPassword
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.viewmodel.credential.CredentialPrompt
import ai.passman.viewmodel.credential.CredentialSubmission
import ai.passman.viewmodel.credential.PasswordProvenance
import ai.passman.viewmodel.credential.SubmittedCredential
import ai.passman.viewmodel.passphrase.PasswordViewModel
import ai.passman.viewvo.navigation.CreateKeyStoreNavigation
import ai.passman.viewvo.navigation.ErrorCreation
import ai.passman.viewvo.navigation.SuccessCreation
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

open class CreateKeyStoreViewModel(
    private val createKeyStore: CreateKeyStore,
    addPassword: AddPassword,
    copyToClipboard: CopyToClipboard,
) : PasswordViewModel() {
    private val submission = CredentialSubmission(addPassword, copyToClipboard)
    private val storeProvenance = PasswordProvenance()
    private val keyProvenance = PasswordProvenance()
    private val generation = Mutex()
    val credentialPrompt = submission.prompt
    val copyFailed = submission.copyFailed
    val navigation = Channel<CreateKeyStoreNavigation>(Channel.RENDEZVOUS)

    val keyStoreName = MutableStateFlow("") // androidKeyStore.jks  myKeyStore.pfx
    val keystorePassword = MutableStateFlow("")
    val keyAlgorithm = MutableStateFlow(KeystoreKeyAlgorithm.RSA)
    val keyAlias = MutableStateFlow("")
    val aliasPassword = MutableStateFlow("")
    val isSaveStorePassToListChecked = MutableStateFlow(false)
    val isSaveKeyPassToListChecked = MutableStateFlow(false)

    /** Stays set once the store exists, so the form cannot create it again while it is still showing. */
    val isLoading = MutableStateFlow(false)

    fun confirmCredentialPrompt(prompt: CredentialPrompt) = submission.confirm(prompt)

    fun cancelCredentialPrompt() = submission.cancel()

    fun copyCredential(value: String) = submission.copy(viewModelScope, value)

    @OptIn(DelicateCoroutinesApi::class)
    fun onCreate() {
        if (isLoading.value || credentialPrompt.value != null || submission.cleared) return
        val request = CreateKeyStore.CreateRequest(
            keystoreName = keyStoreName.value,
            keystorePassword = keystorePassword.value,
            keyAlgorithm = keyAlgorithm.value,
            keyAlias = keyAlias.value,
            aliasPassword = aliasPassword.value,
            keystoreType = KeyStoreType.PKCS12,
        )
        // A generated password can be pasted into the other field and look typed there.
        val generated = storeProvenance.hasSeenGenerated(request.keystorePassword) ||
            keyProvenance.hasSeenGenerated(request.aliasPassword)
        val credentials = listOf(
            SubmittedCredential(
                label = "Keystore password",
                value = request.keystorePassword,
                generated = generated && request.keystorePassword.isNotEmpty(),
                entry = if (isSaveStorePassToListChecked.value) {
                    AddPassword.EntryData(
                        entryName = request.keystoreName,
                        userName = request.keystoreName,
                        password = request.keystorePassword,
                        website = "",
                        notes = "",
                    )
                } else null,
            ),
            SubmittedCredential(
                label = "Alias password",
                value = request.aliasPassword,
                generated = generated && request.aliasPassword.isNotEmpty(),
                entry = if (isSaveKeyPassToListChecked.value) {
                    AddPassword.EntryData(
                        entryName = "${request.keystoreName}: ${request.keyAlias}",
                        userName = request.keyAlias,
                        password = request.aliasPassword,
                        website = "",
                        notes = "",
                    )
                } else null,
            ),
        )
        submission.start(credentials) {
            isLoading.value = true
            viewModelScope.launch(start = CoroutineStart.ATOMIC) {
                if (!isActive) {
                    isLoading.value = false
                    return@launch
                }
                createStore(request, credentials)
            }
        }
    }

    private suspend fun createStore(request: CreateKeyStore.CreateRequest, credentials: List<SubmittedCredential>) {
        // The event notification can fail after the store has been written.
        val outcome = runCatching { createKeyStore(request) }.getOrNull()
        if (submission.cleared) return
        when (outcome) {
            is Outcome.Success -> submission.saveAfterPublication(credentials, "The keystore was created.") {
                navigate(SuccessCreation)
            }
            is Outcome.Error -> {
                isLoading.value = false
                navigate(ErrorCreation("Failed to create: ${outcome.message}"))
            }
            null -> {
                isLoading.value = false
                val message = "The keystore may or may not have been created, so check the keystore list."
                val requested = credentials.filter { it.entry != null }
                if (requested.isEmpty()) {
                    navigate(ErrorCreation(message))
                } else {
                    submission.showUnconfirmed(requested, message, saveAttempted = false)
                }
            }
        }
    }

    private fun navigate(event: CreateKeyStoreNavigation) {
        viewModelScope.launch { navigation.send(event) }
    }

    fun onKeyAlgorithmPicked(keyAlgo: KeystoreKeyAlgorithm) {
        keyAlgorithm.value = keyAlgo
    }

    fun onKeystoreNameChanged(name: String) {
        keyStoreName.value = name
    }

    fun onKeystorePasswordChanged(password: String) {
        storeProvenance.onTyped(keystorePassword.value, password)
        keystorePassword.value = password
    }

    fun onKeyAliasChanged(alias: String) {
        keyAlias.value = alias
    }

    fun onKeyPasswordChanged(keyPass: String) {
        keyProvenance.onTyped(aliasPassword.value, keyPass)
        aliasPassword.value = keyPass
    }

    fun onSaveStorePasswordClicked(isChecked: Boolean) {
        isSaveStorePassToListChecked.value = isChecked
    }

    fun onSaveKeyPasswordClicked(isChecked: Boolean) {
        isSaveKeyPassToListChecked.value = isChecked
    }

    fun onReGenStorePass() = regenerate(keystorePassword)

    fun onReGenKeyPass() = regenerate(aliasPassword)

    private fun regenerate(target: MutableStateFlow<String>) {
        viewModelScope.launch {
            // The base generator writes to one shared flow. Only this click may consume its next value.
            generation.withLock {
                password.value = ""
                onReGenPass()
                target.value = password.first { it.isNotEmpty() }
            }
        }
    }

    override fun onCleared() {
        submission.clear()
        storeProvenance.clear()
        keyProvenance.clear()
        keystorePassword.value = ""
        aliasPassword.value = ""
        password.value = ""
        super.onCleared()
    }
}
