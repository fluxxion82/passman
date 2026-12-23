package ai.passman.viewmodel.keystore.create

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.AddKeystoreKey
import ai.passman.domain.keystore.GetKeystore
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.password.AddPassword
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.user.exception.AuthFailure
import ai.passman.viewmodel.credential.CredentialPrompt
import ai.passman.viewvo.navigation.AddKeyStorKeyNavigation
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.ErrorCreation
import ai.passman.viewvo.navigation.SuccessCreation
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.viewModelScope
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class AddKeystoreKeyCredentialTest {
    private val getKeystore: GetKeystore = mockk()
    private val addKeystoreKey: AddKeystoreKey = mockk()
    private val addPassword: AddPassword = mockk()
    private val copyToClipboard: CopyToClipboard = mockk()
    private val store = KeyStoreInfo("/tmp/store.pfx", "store", "", emptyList(), KeyStoreType.PKCS12)
    private val lookup = MutableStateFlow<KeystoreLookup>(KeystoreLookup.Found(store))
    private val requests = mutableListOf<AddKeystoreKey.UpdateKeystoreRequest>()
    private val entries = mutableListOf<AddPassword.EntryData>()
    private val events = mutableListOf<AddKeyStorKeyNavigation>()
    private val typedPassword = "typed-key-password"
    private val unknownAddition = "The key may or may not have been added, so check the keystore's key list."

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(StandardTestDispatcher())
        coEvery { getKeystore(any()) } returns lookup
        coEvery { addKeystoreKey(capture(requests)) } returns Outcome.Success(Unit)
        coEvery { addPassword(capture(entries)) } returns true
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun TestScope.viewModel(keyPassword: String = ""): AddKeystoreKeyViewModel {
        val vm = AddKeystoreKeyViewModel(
            keystorePath = store.path,
            keystoreName = store.name,
            getKeystore = getKeystore,
            addKeystoreKey = addKeystoreKey,
            addPassword = addPassword,
            copyToClipboard = copyToClipboard,
        )
        backgroundScope.launch {
            for (event in vm.navigation) events.add(event)
        }
        vm.onKeyAliasChanged("signing")
        vm.onKeystorePasswordChanged("store-password")
        vm.onKeyPasswordChanged(keyPassword)
        vm.onSavePasswordClicked(true)
        runCurrent()
        return vm
    }

    @Test
    fun onReGenPass_populatesTheDisplayedKeyPassword() = runTest {
        val vm = viewModel()
        vm.onReGenPass()
        runCurrent()

        assertTrue(vm.keyPassword.value.isNotEmpty(), "Generate must populate the Key password field")
        assertTrue(vm.keyPassword.value == vm.password.value, "The field must show the newly generated password")
        assertSame(vm.password, vm.keyPassword)
        val first = vm.keyPassword.value
        vm.onReGenPass()
        runCurrent()
        assertTrue(vm.keyPassword.value.isNotEmpty() && vm.keyPassword.value != first)
    }

    @Test
    fun onAddKeyClick_submitsTheGeneratedPasswordShownInTheForm() = runTest {
        val vm = viewModel()
        vm.onReGenPass()
        runCurrent()
        val generated = vm.password.value
        val displayed = vm.keyPassword.value
        assertTrue(generated.isNotEmpty(), "The generator must have produced a password before submission")

        vm.onAddKeyClick()
        vm.confirmCredentialPrompt(assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value))
        runCurrent()

        val submitted = requests.single().newKeyPassword
        assertTrue(
            submitted == generated && submitted == displayed,
            "newKeyPassword must contain the generated password shown in the Key password field",
        )
        assertTrue(entries.single().password == submitted)
        assertEquals(SuccessCreation, events.single())
        assertTrue(vm.isLoading.value)
        vm.onAddKeyClick()
        runCurrent()
        assertEquals(1, requests.size)
        assertEquals(1, entries.size)
    }

    @Test
    fun onAddKeyClick_keepsSubmittedSaveChoiceAndAliasDuringEdits() = runTest {
        submitAndEdit(untickSave = true)

        assertEquals(1, entries.size, "Unticking save during addition must not cancel the requested insertion")
        assertEquals("store: signing", entries.single().entryName, "The entry name must use the submitted alias")
        assertEquals("signing", entries.single().userName, "The username must be the submitted alias")
    }

    @Test
    fun onAddKeyClick_savesSubmittedPasswordDespiteEdits() = runTest {
        submitAndEdit(untickSave = false)

        assertEquals(1, entries.size, "The requested password must be inserted exactly once")
        assertTrue(entries.single().password == typedPassword, "Save the submitted password that protects the key")
    }

    private fun TestScope.submitAndEdit(untickSave: Boolean) {
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { addKeystoreKey(capture(requests)) } coAnswers { result.await() }
        val vm = viewModel(typedPassword)
        vm.onAddKeyClick()
        runCurrent()
        assertEquals(1, requests.size, "Key addition must be in progress before editing the form")
        assertEquals("signing", requests.single().newKeyAlias)
        assertTrue(requests.single().newKeyPassword == typedPassword, "The key must use the typed password")

        vm.onKeyAliasChanged("edited")
        vm.onKeyPasswordChanged("edited-key-password")
        if (untickSave) vm.onSavePasswordClicked(false)
        runCurrent()
        result.complete(Outcome.Success(Unit))
        runCurrent()
    }

    @Test
    fun absentDuringAddition_doesNotInterruptSubmission() = runTest {
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { addKeystoreKey(capture(requests)) } coAnswers { result.await() }
        val vm = viewModel(typedPassword)
        vm.onAddKeyClick()
        runCurrent()
        assertEquals(1, requests.size)
        lookup.value = KeystoreLookup.Absent
        runCurrent()
        assertTrue(events.isEmpty(), "Removing the store during addition must not navigate back")
        assertTrue(vm.isLoading.value)
        result.complete(Outcome.Success(Unit))
        runCurrent()
        assertTrue(entries.single().password == typedPassword)
        assertEquals(SuccessCreation, events.single())
    }

    @Test
    fun absentDuringUnconfirmedSave_keepsOriginalPasswordUntilAcknowledged() = runTest {
        coEvery { addPassword(capture(entries)) } returns false
        val vm = viewModel(typedPassword)
        vm.onAddKeyClick()
        runCurrent()
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        vm.onKeyPasswordChanged("edited key")
        lookup.value = KeystoreLookup.Absent
        runCurrent()
        assertSame(prompt, vm.credentialPrompt.value)
        assertTrue(events.isEmpty(), "Removing the store must not close the recovery prompt")
        checkUnconfirmed(vm, typedPassword)
    }

    @Test
    fun absentDuringKeepPrompt_isIgnoredUntilANewIdleLookup() = runTest {
        val vm = viewModel()
        val keep = submitGenerated(vm)
        assertFalse(vm.isLoading.value)
        lookup.value = KeystoreLookup.Absent
        runCurrent()
        assertSame(keep, vm.credentialPrompt.value)
        vm.cancelCredentialPrompt()
        runCurrent()
        assertTrue(events.isEmpty(), "Cancelling the prompt must not replay an earlier absence")
        lookup.value = KeystoreLookup.Found(store)
        runCurrent()
        lookup.value = KeystoreLookup.Absent
        runCurrent()
        assertEquals(Back, events.single())
    }

    @Test
    fun onAddKeyClick_unconfirmedSaveKeepsFormOpen() = runTest {
        coEvery { addPassword(capture(entries)) } returns false
        val vm = viewModel(typedPassword)
        vm.onAddKeyClick()
        runCurrent()

        assertEquals(1, entries.size, "The requested insertion must be attempted exactly once")
        assertFalse(SuccessCreation in events, "An unconfirmed password save must not navigate away with SuccessCreation")
        checkUnconfirmed(vm, typedPassword)
    }

    @Test
    fun onAddKeyClick_generatedPasswordRequiresAcknowledgement() = runTest {
        val vm = viewModel()
        val keep = submitGenerated(vm)
        vm.cancelCredentialPrompt()
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertFalse(vm.isLoading.value)
        assertTrue(vm.keyPassword.value == keep.credentials.single().value)
        assertTrue(vm.keystorePassword.value == "store-password")
        assertEquals("signing", vm.keyAlias.value)
        assertTrue(vm.isSavePassToListChecked.value)
        vm.onAddKeyClick()
        runCurrent()
        assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        assertTrue(requests.isEmpty() && entries.isEmpty())
    }

    private fun TestScope.submitGenerated(vm: AddKeystoreKeyViewModel): CredentialPrompt.KeepBeforeCreating {
        vm.onReGenPass()
        runCurrent()
        assertTrue(vm.keyPassword.value.isNotEmpty(), "The generated password must be present before submission")
        vm.onAddKeyClick()
        runCurrent()
        assertEquals(0, requests.size, "Key addition must wait for acknowledgement of the generated password")
        assertTrue(entries.isEmpty())
        val keep = assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        assertEquals("Key password", keep.credentials.single().label)
        assertTrue(keep.credentials.single().value == vm.keyPassword.value)
        return keep
    }

    @Test
    fun onAddKeyClick_unsavedGeneratedPasswordStillRequiresAcknowledgement() = runTest {
        val vm = viewModel()
        vm.onSavePasswordClicked(false)
        val keep = submitGenerated(vm)
        vm.onSavePasswordClicked(true)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertTrue(requests.single().newKeyPassword == keep.credentials.single().value)
        assertTrue(entries.isEmpty())
        assertEquals(SuccessCreation, events.single())
        assertTrue(vm.isLoading.value)
    }

    @Test
    fun onAddKeyClick_typedEditAfterGenerationIsKeptSubmittedAndSaved() = runTest {
        val vm = viewModel()
        vm.onReGenPass()
        runCurrent()
        val edited = vm.keyPassword.value + "edit"
        vm.onKeyPasswordChanged(edited)
        assertTrue(vm.password.value == edited)
        vm.onAddKeyClick()
        runCurrent()
        assertTrue(requests.isEmpty())
        val keep = assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        assertTrue(keep.credentials.single().value == edited)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertTrue(requests.single().newKeyPassword == edited)
        assertTrue(entries.single().password == edited)
    }

    @Test
    fun onAddKeyClick_typedFormIsCapturedBeforeDispatch() = runTest {
        val vm = viewModel()
        vm.onKeyAlgorithmPicked(KeystoreKeyAlgorithm.AES)
        vm.onKeystorePasswordChanged("submitted store")
        vm.onKeyPasswordChanged(typedPassword)
        vm.onKeyAliasChanged("backup")
        vm.onSavePasswordClicked(false)
        vm.onAddKeyClick()
        assertTrue(vm.isLoading.value)
        vm.onKeyAlgorithmPicked(KeystoreKeyAlgorithm.RSA)
        vm.onKeystorePasswordChanged("edited store")
        vm.onKeyPasswordChanged("edited key")
        vm.onKeyAliasChanged("edited")
        vm.onSavePasswordClicked(true)
        runCurrent()

        val request = requests.single()
        assertEquals(KeystoreKeyAlgorithm.AES, request.newKeyAlgo)
        assertEquals("backup", request.newKeyAlias)
        assertTrue(request.keystorePassword == "submitted store")
        assertTrue(request.newKeyPassword == typedPassword)
        assertTrue(entries.isEmpty())
        assertEquals(SuccessCreation, events.single())
    }

    @Test
    fun onAddKeyClick_editsDuringPromptCannotChangeRequestOrSaveChoice() = runTest {
        val vm = viewModel()
        val keep = submitGenerated(vm)
        vm.keyStoreName.value = "other"
        vm.onKeyAliasChanged("edited")
        vm.onKeyAlgorithmPicked(KeystoreKeyAlgorithm.AES)
        vm.onKeystorePasswordChanged("edited store")
        vm.onKeyPasswordChanged("edited key")
        vm.onSavePasswordClicked(false)
        vm.onAddKeyClick()
        assertSame(keep, vm.credentialPrompt.value)
        vm.confirmCredentialPrompt(keep)
        vm.confirmCredentialPrompt(keep)
        runCurrent()

        val request = requests.single()
        assertEquals(store.path, request.keystorePath)
        assertEquals(store.name, request.keystoreName)
        assertEquals("signing", request.newKeyAlias)
        assertEquals(KeystoreKeyAlgorithm.RSA, request.newKeyAlgo)
        assertTrue(request.keystorePassword == "store-password")
        assertTrue(request.newKeyPassword == keep.credentials.single().value)
        assertEquals("store: signing", entries.single().entryName)
        assertEquals("signing", entries.single().userName)
        assertTrue(entries.single().password == request.newKeyPassword)
        assertEquals(SuccessCreation, events.single())
    }

    @Test
    fun onAddKeyClick_regenerationDuringAdditionCannotReplaceSubmittedPassword() = runTest {
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { addKeystoreKey(capture(requests)) } coAnswers { result.await() }
        val vm = viewModel()
        val keep = submitGenerated(vm)
        val original = keep.credentials.single().value
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertTrue(requests.single().newKeyPassword == original)
        assertTrue(entries.isEmpty())
        vm.onReGenPass()
        runCurrent()
        assertTrue(vm.keyPassword.value != original)
        result.complete(Outcome.Success(Unit))
        runCurrent()
        assertTrue(entries.single().password == original)
        assertEquals(SuccessCreation, events.single())
    }

    @Test
    fun onAddKeyClick_thrownSaveKeepsOriginalPassword() = runTest {
        coEvery { addPassword(capture(entries)) } throws IllegalStateException("Write failed")
        val vm = viewModel(typedPassword)
        vm.onAddKeyClick()
        runCurrent()
        checkUnconfirmed(vm, typedPassword)
    }

    @Test
    fun onAddKeyClick_interruptedSaveKeepsOriginalPassword() = runTest {
        coEvery { addPassword(capture(entries)) } throws CancellationException("Write interrupted")
        val vm = viewModel(typedPassword)
        vm.onAddKeyClick()
        runCurrent()
        checkUnconfirmed(vm, typedPassword)
    }

    @Test
    fun onAddKeyClick_cancelledAfterPublicationRecoversPasswordWithoutStartingSave() = runTest {
        val vm = viewModel()
        coEvery { addKeystoreKey(capture(requests)) } coAnswers {
            vm.viewModelScope.coroutineContext.cancelChildren()
            Outcome.Success(Unit)
        }
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        checkUnconfirmed(vm, keep.credentials.single().value, attempts = 0)
    }

    @Test
    fun onAddKeyClick_cancelledDuringSaveRecoversOriginalPasswordWithoutRetry() = runTest {
        coEvery { addPassword(capture(entries)) } coAnswers { awaitCancellation() }
        val vm = viewModel()
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertEquals(1, entries.size)
        vm.onReGenPass()
        runCurrent()
        assertTrue(vm.keyPassword.value != keep.credentials.single().value)
        vm.viewModelScope.coroutineContext.cancelChildren()
        runCurrent()
        checkUnconfirmed(vm, keep.credentials.single().value)
    }

    private fun TestScope.checkUnconfirmed(vm: AddKeystoreKeyViewModel, original: String, attempts: Int = 1) {
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertTrue(prompt.saveAttempted)
        assertEquals("The key was added.", prompt.publicationMessage)
        assertEquals("Key password", prompt.credentials.single().label)
        assertTrue(prompt.credentials.single().value == original)
        assertTrue(requests.single().newKeyPassword == original)
        assertEquals(attempts, entries.size)
        assertTrue(entries.all { it.password == original })
        assertTrue(vm.isLoading.value)
        vm.cancelCredentialPrompt()
        vm.onAddKeyClick()
        runCurrent()
        assertSame(prompt, vm.credentialPrompt.value)
        assertTrue(events.isEmpty())
        vm.confirmCredentialPrompt(prompt)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertTrue(vm.isLoading.value)
        vm.onAddKeyClick()
        runCurrent()
        assertEquals(SuccessCreation, events.single())
        assertEquals(1, requests.size)
        assertEquals(attempts, entries.size)
    }

    @Test
    fun onAddKeyClick_refusedAliasCanBeCorrectedWithoutAnotherAcknowledgement() = runTest {
        coEvery { addKeystoreKey(capture(requests)) } returns
            Outcome.Error("Alias already exists", AuthFailure.KeystoreCreationFailure) andThen Outcome.Success(Unit)
        val vm = viewModel()
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertEquals(ErrorCreation("Alias already exists"), events.single())
        assertFalse(vm.isLoading.value)
        assertTrue(entries.isEmpty())
        vm.onKeyAliasChanged("corrected")
        vm.onAddKeyClick()
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertEquals(listOf("signing", "corrected"), requests.map { it.newKeyAlias })
        assertTrue(requests.all { it.newKeyPassword == keep.credentials.single().value })
        assertEquals("corrected", entries.single().userName)
        assertTrue(entries.single().password == keep.credentials.single().value)
        assertEquals(SuccessCreation, events.last())
    }

    @Test
    fun onAddKeyClick_unknownAdditionSkipsSaveAndAllowsResubmissionAfterAcknowledgement() = runTest {
        coEvery { addKeystoreKey(capture(requests)) } throws IllegalStateException("Event failed") andThen
            Outcome.Success(Unit)
        val vm = viewModel()
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertFalse(prompt.saveAttempted)
        assertEquals(unknownAddition, prompt.publicationMessage)
        assertEquals("Key password", prompt.credentials.single().label)
        assertTrue(prompt.credentials.single().value == keep.credentials.single().value)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertTrue(entries.isEmpty() && events.isEmpty())
        assertFalse(vm.isLoading.value)
        vm.onAddKeyClick()
        runCurrent()
        assertEquals(2, requests.size)
        assertEquals(1, entries.size)
        assertEquals(SuccessCreation, events.single())
    }

    @Test
    fun onAddKeyClick_unknownAdditionWithoutSaveReportsUncertaintyAndKeepsForm() = runTest {
        coEvery { addKeystoreKey(capture(requests)) } throws CancellationException("Interrupted")
        val vm = viewModel(typedPassword)
        vm.onSavePasswordClicked(false)
        vm.onAddKeyClick()
        runCurrent()
        assertEquals(ErrorCreation(unknownAddition), events.single())
        assertNull(vm.credentialPrompt.value)
        assertFalse(vm.isLoading.value)
        assertTrue(entries.isEmpty())
    }

    @Test
    fun onAddKeyClick_cancelledDuringAdditionKeepsOriginalPasswordOnLiveForm() = runTest {
        coEvery { addKeystoreKey(capture(requests)) } coAnswers { awaitCancellation() }
        val vm = viewModel()
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertEquals(1, requests.size)
        vm.onReGenPass()
        runCurrent()
        vm.viewModelScope.coroutineContext.cancelChildren()
        runCurrent()
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertFalse(prompt.saveAttempted)
        assertTrue(prompt.credentials.single().value == keep.credentials.single().value)
        assertFalse(vm.isLoading.value)
        assertTrue(entries.isEmpty() && events.isEmpty())
    }

    @Test
    fun copyCredential_copiesOnlyTheShownKeyPasswordAfterRegeneration() = runTest {
        val copied = mutableListOf<String>()
        coEvery { copyToClipboard(capture(copied)) } returns Unit
        val vm = viewModel()
        val keep = submitGenerated(vm)
        vm.onReGenPass()
        runCurrent()
        vm.copyCredential(keep.credentials.single().value)
        runCurrent()
        assertTrue(copied.single() == keep.credentials.single().value)
        assertTrue(copied.single() != vm.keystorePassword.value)
        assertSame(keep, vm.credentialPrompt.value)
    }

    private fun ViewModelStore.disposeForm(vm: AddKeystoreKeyViewModel) {
        clear()
        assertNull(vm.credentialPrompt.value, "Disposal must immediately drop the prompt")
        assertTrue(vm.keyPassword.value.isEmpty())
        assertTrue(vm.password.value.isEmpty())
        assertTrue(vm.keystorePassword.value.isEmpty())
    }

    @Test
    fun onAddKeyClick_disposedWhileKeepPromptOpenDropsSubmission() = runTest {
        val vm = viewModel()
        val owner = ViewModelStore().apply { put("form", vm) }
        val keep = submitGenerated(vm)
        owner.disposeForm(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertTrue(requests.isEmpty() && entries.isEmpty() && events.isEmpty())
    }

    @Test
    fun onAddKeyClick_disposedAfterPublicationDoesNotStartSaving() = runTest {
        val vm = viewModel()
        val owner = ViewModelStore().apply { put("form", vm) }
        var disposed = false
        coEvery { addKeystoreKey(capture(requests)) } coAnswers {
            owner.disposeForm(vm)
            disposed = true
            Outcome.Success(Unit)
        }
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertTrue(disposed)
        assertTrue(requests.single().newKeyPassword == keep.credentials.single().value)
        assertTrue(entries.isEmpty() && events.isEmpty())
        assertNull(vm.credentialPrompt.value)
    }

    @Test
    fun onAddKeyClick_disposedDuringInsertionDoesNotRetryOrPrompt() = runTest {
        val result = CompletableDeferred<Boolean>()
        coEvery { addPassword(capture(entries)) } coAnswers { result.await() }
        val vm = viewModel()
        val owner = ViewModelStore().apply { put("form", vm) }
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertTrue(entries.single().password == keep.credentials.single().value)
        owner.disposeForm(vm)
        result.complete(false)
        runCurrent()
        assertEquals(1, entries.size)
        assertTrue(events.isEmpty())
        assertNull(vm.credentialPrompt.value)
    }

    @Test
    fun onAddKeyClick_disposedWhileSavePromptOpenDropsContinuation() = runTest {
        coEvery { addPassword(capture(entries)) } returns false
        val vm = viewModel()
        val owner = ViewModelStore().apply { put("form", vm) }
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        owner.disposeForm(vm)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertTrue(events.isEmpty())
        assertEquals(1, entries.size)
    }
}
