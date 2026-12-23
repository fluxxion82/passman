package ai.passman.viewmodel.keystore.create

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.CreateKeyStore
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.password.AddPassword
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.user.exception.AuthFailure
import ai.passman.viewmodel.credential.CredentialPrompt
import ai.passman.viewvo.navigation.CreateKeyStoreNavigation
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
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class CreateKeyStoreCredentialTest {
    private val createKeyStore: CreateKeyStore = mockk()
    private val addPassword: AddPassword = mockk()
    private val copyToClipboard: CopyToClipboard = mockk()
    private val success = Outcome.Success(mockk<KeyStoreInfo>())
    private val requests = mutableListOf<CreateKeyStore.CreateRequest>()
    private val entries = mutableListOf<AddPassword.EntryData>()
    private val events = mutableListOf<CreateKeyStoreNavigation>()
    private val storePassword = "typed-store-password"
    private val keyPassword = "typed-key-password"

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(StandardTestDispatcher())
        coEvery { createKeyStore(capture(requests)) } returns success
        coEvery { addPassword(capture(entries)) } returns true
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun TestScope.viewModel(): CreateKeyStoreViewModel {
        val vm = CreateKeyStoreViewModel(createKeyStore, addPassword, copyToClipboard)
        backgroundScope.launch {
            for (event in vm.navigation) events.add(event)
        }
        vm.onKeystoreNameChanged("release")
        vm.onKeyAliasChanged("signing")
        vm.onKeystorePasswordChanged(storePassword)
        vm.onKeyPasswordChanged(keyPassword)
        vm.onSaveStorePasswordClicked(true)
        vm.onSaveKeyPasswordClicked(true)
        runCurrent()
        return vm
    }

    @Test
    fun onCreate_keepsSubmittedSaveChoicesAndNamesDuringEdits() = runTest {
        val vm = viewModel()
        val result = CompletableDeferred<Outcome<KeyStoreInfo>>()
        coEvery { createKeyStore(capture(requests)) } coAnswers { result.await() }
        vm.onCreate()
        runCurrent()
        assertEquals(1, requests.size, "Creation must be in progress before editing the form")

        vm.onKeystoreNameChanged("debug")
        vm.onKeyAliasChanged("testing")
        vm.onKeystorePasswordChanged("edited-store-password")
        vm.onKeyPasswordChanged("edited-key-password")
        vm.onSaveStorePasswordClicked(false)
        vm.onSaveKeyPasswordClicked(false)
        runCurrent()
        result.complete(success)
        runCurrent()

        assertEquals(2, entries.size, "Unticking both saves during creation must not cancel either requested insertion")
        assertEquals(listOf("release", "release: signing"), entries.map { it.entryName }, "Use the submitted entry names")
        assertEquals(listOf("release", "signing"), entries.map { it.userName }, "Use the submitted store name and alias")
    }

    @Test
    fun onCreate_savesBothSubmittedPasswordsDespiteEdits() = runTest {
        val vm = viewModel()
        val result = CompletableDeferred<Outcome<KeyStoreInfo>>()
        coEvery { createKeyStore(capture(requests)) } coAnswers { result.await() }
        vm.onCreate()
        runCurrent()
        assertEquals(1, requests.size, "Creation must be in progress before changing the passwords")
        val request = requests.single()
        assertTrue(
            request.keystorePassword == storePassword && request.aliasPassword == keyPassword,
            "Creation must start with both typed passwords",
        )

        vm.onKeystorePasswordChanged("edited-store-password")
        vm.onKeyPasswordChanged("edited-key-password")
        runCurrent()
        result.complete(success)
        runCurrent()

        assertEquals(2, entries.size, "Both requested credentials must be inserted once")
        assertTrue(entries[0].password == storePassword, "Save the keystore password that protected the new store")
        assertTrue(entries[1].password == keyPassword, "Save the key password that protected the new alias")
    }

    @Test
    fun onCreate_unconfirmedStoreSaveKeepsFormOpen() = runTest {
        checkSaveResults(storeSaved = false, keySaved = true)
    }

    @Test
    fun onCreate_unconfirmedKeySaveKeepsFormOpen() = runTest {
        checkSaveResults(storeSaved = true, keySaved = false)
    }

    @Test
    fun onCreate_twoUnconfirmedSavesKeepFormOpen() = runTest {
        checkSaveResults(storeSaved = false, keySaved = false)
    }

    private fun TestScope.checkSaveResults(storeSaved: Boolean, keySaved: Boolean) {
        coEvery { addPassword(capture(entries)) } returns storeSaved andThen keySaved
        val vm = viewModel()
        vm.onCreate()
        runCurrent()

        assertEquals(
            listOf("release", "release: signing"), entries.map { it.entryName },
            "An unconfirmed save must not skip or repeat either requested insertion",
        )
        assertFalse(
            SuccessCreation in events,
            "Unconfirmed saves must keep the form open (store confirmed=$storeSaved, key confirmed=$keySaved)",
        )
    }

    private class InsertionFailure : RuntimeException()

    @Test
    fun onCreate_thrownStoreSaveStillAttemptsKeySaveAndKeepsFormOpen() = runTest {
        coEvery { addPassword(capture(entries)) } throws InsertionFailure() andThen true
        val vm = viewModel()
        vm.onCreate()
        runCurrent()

        assertEquals(
            listOf("release", "release: signing"), entries.map { it.entryName },
            "A thrown keystore password insertion must still allow exactly one key password insertion",
        )
        assertFalse(SuccessCreation in events, "A thrown insertion must keep the form open")
    }

    @Test
    fun regenerateStoreTwice_usesTheNewValueForEachClick() = runTest {
        val vm = viewModel()
        vm.onReGenStorePass()
        runCurrent()
        val first = vm.keystorePassword.value
        assertTrue(first.isNotEmpty() && first == vm.password.value)
        vm.onReGenStorePass()
        runCurrent()
        assertTrue(vm.keystorePassword.value != first, "A second click must replace the keystore password")
        assertTrue(vm.keystorePassword.value == vm.password.value)
        assertTrue(vm.aliasPassword.value == keyPassword)
    }

    @Test
    fun regenerateKeyTwice_usesTheNewValueForEachClick() = runTest {
        val vm = viewModel()
        vm.onReGenKeyPass()
        runCurrent()
        val first = vm.aliasPassword.value
        assertTrue(first.isNotEmpty() && first == vm.password.value)
        vm.onReGenKeyPass()
        runCurrent()
        assertTrue(vm.aliasPassword.value != first, "A second click must replace the key password")
        assertTrue(vm.aliasPassword.value == vm.password.value)
        assertTrue(vm.keystorePassword.value == storePassword)
    }

    @Test
    fun regenerateBothWithoutDispatch_routesEachResultToItsFieldAndFinishes() = runTest {
        val vm = viewModel()
        vm.onReGenStorePass()
        vm.onReGenKeyPass()
        runCurrent()
        assertTrue(vm.keystorePassword.value.isNotEmpty() && vm.keystorePassword.value != storePassword)
        assertTrue(vm.aliasPassword.value.isNotEmpty() && vm.aliasPassword.value != keyPassword)
        assertTrue(vm.keystorePassword.value != vm.aliasPassword.value)
        assertTrue(vm.aliasPassword.value == vm.password.value, "The second result belongs to the key field")
        assertTrue(vm.viewModelScope.coroutineContext.job.children.none(), "No generator collector may remain waiting")
    }

    @Test
    fun onCreate_generatedStorePasswordRequiresAcknowledgement() = runTest {
        val vm = viewModel()
        vm.onReGenStorePass()
        runCurrent()
        assertTrue(
            vm.keystorePassword.value.isNotEmpty() && vm.keystorePassword.value != storePassword,
            "The keystore password must have been regenerated before submission",
        )
        vm.onCreate()
        runCurrent()

        assertEquals(0, requests.size, "Creation must wait for acknowledgement of the generated keystore password")
        val prompt = assertBothPasswordsToKeep(vm)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertTrue(requests.single().keystorePassword == prompt.credentials[0].value)
        assertTrue(requests.single().aliasPassword == keyPassword)
    }

    @Test
    fun onCreate_generatedKeyPasswordRequiresAcknowledgement() = runTest {
        val vm = viewModel()
        vm.onReGenKeyPass()
        runCurrent()
        assertTrue(
            vm.aliasPassword.value.isNotEmpty() && vm.aliasPassword.value != keyPassword,
            "The key password must have been regenerated before submission",
        )
        vm.onCreate()
        runCurrent()

        assertEquals(0, requests.size, "Creation must wait for acknowledgement of the generated key password")
        val prompt = assertBothPasswordsToKeep(vm)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertTrue(requests.single().aliasPassword == prompt.credentials[1].value)
        assertTrue(requests.single().keystorePassword == storePassword)
    }

    @Test
    fun onCreate_generatedStorePasswordPastedIntoAliasStillNeedsAcknowledgement() = runTest {
        val vm = viewModel()
        vm.onReGenStorePass()
        runCurrent()
        val copied = copyAndCancel(vm, "Keystore password")
        vm.onKeyPasswordChanged(copied)
        vm.onReGenStorePass()
        runCurrent()
        vm.onCreate()
        runCurrent()
        val prompt = assertBothPasswordsToKeep(vm)
        assertTrue(prompt.credentials[0].value != copied)
        assertTrue(prompt.credentials[1].value == copied)
        assertEquals(0, requests.size)
    }

    @Test
    fun onCreate_generatedAliasPasswordPastedIntoStoreStillNeedsAcknowledgement() = runTest {
        val vm = viewModel()
        vm.onReGenKeyPass()
        runCurrent()
        val copied = copyAndCancel(vm, "Alias password")
        vm.onKeystorePasswordChanged(copied)
        vm.onReGenKeyPass()
        runCurrent()
        vm.onCreate()
        runCurrent()
        val prompt = assertBothPasswordsToKeep(vm)
        assertTrue(prompt.credentials[0].value == copied)
        assertTrue(prompt.credentials[1].value != copied)
        assertEquals(0, requests.size)
    }

    private fun TestScope.copyAndCancel(vm: CreateKeyStoreViewModel, label: String): String {
        val copied = mutableListOf<String>()
        coEvery { copyToClipboard(capture(copied)) } returns Unit
        vm.onCreate()
        val prompt = assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        vm.copyCredential(prompt.credentials.single { it.label == label }.value)
        runCurrent()
        vm.cancelCredentialPrompt()
        return copied.single()
    }

    @Test
    fun onCreate_clearingGeneratedFieldStillPromptsForOtherNonEmptyPassword() = runTest {
        val vm = viewModel()
        vm.onReGenStorePass()
        runCurrent()
        vm.onKeystorePasswordChanged("")
        vm.onCreate()
        runCurrent()
        val prompt = assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        assertEquals("Alias password", prompt.credentials.single().label)
        assertTrue(prompt.credentials.single().value == keyPassword)
        assertEquals(0, requests.size)
    }

    private fun TestScope.submitGenerated(vm: CreateKeyStoreViewModel): CredentialPrompt.KeepBeforeCreating {
        vm.onReGenStorePass()
        vm.onReGenKeyPass()
        runCurrent()
        vm.onCreate()
        runCurrent()
        assertEquals(0, requests.size)
        assertEquals(0, entries.size)
        return assertBothPasswordsToKeep(vm)
    }

    private fun assertBothPasswordsToKeep(vm: CreateKeyStoreViewModel): CredentialPrompt.KeepBeforeCreating {
        val prompt = assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        assertEquals(listOf("Keystore password", "Alias password"), prompt.credentials.map { it.label })
        assertTrue(prompt.credentials[0].value == vm.keystorePassword.value)
        assertTrue(prompt.credentials[1].value == vm.aliasPassword.value)
        return prompt
    }

    @Test
    fun onCreate_cancelKeepsBothGeneratedPasswordsWithoutAcknowledging() = runTest {
        val vm = viewModel()
        val prompt = submitGenerated(vm)
        vm.cancelCredentialPrompt()
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertFalse(vm.isLoading.value)
        assertTrue(vm.keystorePassword.value == prompt.credentials[0].value)
        assertTrue(vm.aliasPassword.value == prompt.credentials[1].value)
        vm.onCreate()
        runCurrent()
        assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        assertEquals(0, requests.size)
        assertEquals(0, entries.size)
    }

    @Test
    fun onCreate_editsDuringPromptCannotReplaceTheSubmittedRequestOrSaveChoices() = runTest {
        val vm = viewModel()
        vm.onKeyAlgorithmPicked(KeystoreKeyAlgorithm.AES)
        val prompt = submitGenerated(vm)
        vm.onKeystoreNameChanged("debug")
        vm.onKeyAliasChanged("testing")
        vm.onKeyAlgorithmPicked(KeystoreKeyAlgorithm.RSA)
        vm.onKeystorePasswordChanged("edited-store")
        vm.onKeyPasswordChanged("edited-key")
        vm.onSaveStorePasswordClicked(false)
        vm.onSaveKeyPasswordClicked(false)
        vm.onCreate()
        runCurrent()
        assertSame(prompt, vm.credentialPrompt.value)
        vm.confirmCredentialPrompt(prompt)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()

        val request = requests.single()
        assertEquals("release", request.keystoreName)
        assertEquals("signing", request.keyAlias)
        assertEquals(KeystoreKeyAlgorithm.AES, request.keyAlgorithm)
        assertTrue(request.keystorePassword == prompt.credentials[0].value)
        assertTrue(request.aliasPassword == prompt.credentials[1].value)
        assertEquals(listOf("release", "release: signing"), entries.map { it.entryName })
        assertTrue(entries[0].password == request.keystorePassword)
        assertTrue(entries[1].password == request.aliasPassword)
        assertEquals(SuccessCreation, events.single())
    }

    @Test
    fun onCreate_typedValuesAndSaveChoicesAreCapturedBeforeDispatch() = runTest {
        val vm = viewModel()
        vm.onKeystoreNameChanged("archive")
        vm.onKeyAliasChanged("backup")
        vm.onKeyAlgorithmPicked(KeystoreKeyAlgorithm.AES)
        vm.onKeystorePasswordChanged("store at submit")
        vm.onKeyPasswordChanged("key at submit")
        vm.onSaveKeyPasswordClicked(false)
        vm.onCreate()
        assertTrue(vm.isLoading.value)
        vm.onCreate()
        vm.onKeystoreNameChanged("later")
        vm.onKeyAliasChanged("other")
        vm.onKeyAlgorithmPicked(KeystoreKeyAlgorithm.RSA)
        vm.onKeystorePasswordChanged("later store")
        vm.onKeyPasswordChanged("later key")
        vm.onSaveKeyPasswordClicked(true)
        vm.onSaveStorePasswordClicked(false)
        runCurrent()

        val request = requests.single()
        assertEquals("archive", request.keystoreName)
        assertEquals("backup", request.keyAlias)
        assertEquals(KeystoreKeyAlgorithm.AES, request.keyAlgorithm)
        assertTrue(request.keystorePassword == "store at submit" && request.aliasPassword == "key at submit")
        assertEquals("archive", entries.single().entryName)
        assertTrue(entries.single().password == request.keystorePassword)
        assertEquals(SuccessCreation, events.single())
    }

    @Test
    fun onCreate_bothGeneratedRequireAcknowledgementWhenNeitherIsSaved() = runTest {
        val vm = viewModel()
        vm.onSaveStorePasswordClicked(false)
        vm.onSaveKeyPasswordClicked(false)
        val prompt = submitGenerated(vm)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals(1, requests.size)
        assertEquals(0, entries.size)
        assertEquals(SuccessCreation, events.single())
        assertTrue(vm.isLoading.value)
        vm.onCreate()
        runCurrent()
        assertEquals(1, requests.size)
    }

    @Test
    fun onCreate_unsavedGeneratedStoreStillPromptsAndOnlyRequestedKeyIsInserted() = runTest {
        val vm = viewModel()
        vm.onSaveStorePasswordClicked(false)
        val prompt = submitGenerated(vm)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals("release: signing", entries.single().entryName)
        assertTrue(entries.single().password == prompt.credentials[1].value)
        assertEquals(SuccessCreation, events.single())
    }

    @Test
    fun onCreate_regenerationDuringCreationCannotReplaceEitherPassword() = runTest {
        val result = CompletableDeferred<Outcome<KeyStoreInfo>>()
        coEvery { createKeyStore(capture(requests)) } coAnswers { result.await() }
        coEvery { addPassword(capture(entries)) } returns false
        val vm = viewModel()
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertEquals(1, requests.size)
        assertEquals(0, entries.size)
        vm.onReGenStorePass()
        vm.onReGenKeyPass()
        runCurrent()
        assertTrue(vm.keystorePassword.value != keep.credentials[0].value)
        assertTrue(vm.aliasPassword.value != keep.credentials[1].value)
        result.complete(success)
        runCurrent()
        val recovery = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertEquals(2, recovery.credentials.size)
        assertTrue(requests.single().keystorePassword == keep.credentials[0].value)
        assertTrue(requests.single().aliasPassword == keep.credentials[1].value)
        assertEquals(2, entries.size)
        for (index in entries.indices) {
            assertTrue(entries[index].password == keep.credentials[index].value)
            assertTrue(recovery.credentials[index].value == keep.credentials[index].value)
        }
    }

    private enum class SaveResult { CONFIRMED, FALSE, THROWN, INTERRUPTED }

    @Test
    fun onCreate_eachPairOfSaveResultsRecoversOnlyUnconfirmedCredentials() = runTest {
        for (store in SaveResult.entries) {
            for (key in SaveResult.entries) {
                checkSavePair(store, key)
            }
        }
    }

    private fun TestScope.checkSavePair(store: SaveResult, key: SaveResult) {
        val case = "store=$store, key=$key"
        requests.clear()
        entries.clear()
        events.clear()
        coEvery { addPassword(capture(entries)) } coAnswers {
            val result = if (firstArg<AddPassword.EntryData>().userName == "release") store else key
            when (result) {
                SaveResult.CONFIRMED -> true
                SaveResult.FALSE -> false
                SaveResult.THROWN -> throw InsertionFailure()
                SaveResult.INTERRUPTED -> throw CancellationException("Write interrupted")
            }
        }
        val vm = viewModel()
        vm.onCreate()
        runCurrent()
        assertTrue(vm.isLoading.value, "Creation must stay disabled after publication ($case)")
        val expectedLabels = buildList {
            if (store != SaveResult.CONFIRMED) add("Keystore password")
            if (key != SaveResult.CONFIRMED) add("Alias password")
        }
        if (expectedLabels.isNotEmpty()) {
            val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value, case)
            assertTrue(prompt.saveAttempted, case)
            assertEquals("The keystore was created.", prompt.publicationMessage, case)
            assertEquals(expectedLabels, prompt.credentials.map { it.label }, case)
            for (credential in prompt.credentials) {
                val expected = if (credential.label == "Keystore password") storePassword else keyPassword
                assertTrue(credential.value == expected, "Wrong credential for ${credential.label} ($case)")
            }
            vm.cancelCredentialPrompt()
            vm.onCreate()
            runCurrent()
            assertSame(prompt, vm.credentialPrompt.value, case)
            assertTrue(events.isEmpty(), case)
            vm.confirmCredentialPrompt(prompt)
            vm.confirmCredentialPrompt(prompt)
            runCurrent()
        }
        assertNull(vm.credentialPrompt.value, case)
        assertEquals(SuccessCreation, events.single(), case)
        assertTrue(vm.isLoading.value, case)
        vm.onCreate()
        runCurrent()
        assertEquals(1, requests.size, case)
        assertEquals(listOf("release", "release: signing"), entries.map { it.entryName }, case)
        assertTrue(entries[0].password == storePassword && entries[1].password == keyPassword, case)
        assertEquals(1, events.size, case)
    }

    @Test
    fun onCreate_retryAfterFailureDoesNotAskAgainForAcknowledgedPasswords() = runTest {
        coEvery { createKeyStore(capture(requests)) } returns
            Outcome.Error("Name in use", AuthFailure.KeystoreCreationFailure) andThen success
        val vm = viewModel()
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertFalse(vm.isLoading.value)
        assertEquals(ErrorCreation("Failed to create: Name in use"), events.single())
        assertEquals(0, entries.size)
        vm.onKeystoreNameChanged("new name")
        vm.onCreate()
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertEquals(2, requests.size)
        assertTrue(requests.all { it.keystorePassword == keep.credentials[0].value })
        assertTrue(requests.all { it.aliasPassword == keep.credentials[1].value })
        assertEquals(2, entries.size)
        assertEquals(SuccessCreation, events.last())
    }

    @Test
    fun onCreate_unknownCreationShowsOnlyRequestedPasswordsAndAllowsResubmission() = runTest {
        coEvery { createKeyStore(capture(requests)) } throws IllegalStateException("Event failed") andThen success
        val vm = viewModel()
        vm.onSaveKeyPasswordClicked(false)
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertFalse(prompt.saveAttempted)
        assertTrue(prompt.publicationMessage.contains("check the keystore list"))
        assertEquals("Keystore password", prompt.credentials.single().label)
        assertTrue(prompt.credentials.single().value == keep.credentials[0].value)
        assertEquals(0, entries.size)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertTrue(events.isEmpty())
        assertFalse(vm.isLoading.value)
        vm.onCreate()
        runCurrent()
        assertEquals(2, requests.size)
        assertEquals(1, entries.size)
        assertEquals(SuccessCreation, events.single())
    }

    @Test
    fun onCreate_cancelledCreationOnLiveFormKeepsBothOriginalPasswords() = runTest {
        coEvery { createKeyStore(capture(requests)) } coAnswers { awaitCancellation() }
        val vm = viewModel()
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        vm.onReGenStorePass()
        vm.onReGenKeyPass()
        runCurrent()
        vm.viewModelScope.coroutineContext.cancelChildren()
        runCurrent()
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertFalse(prompt.saveAttempted)
        assertEquals(2, prompt.credentials.size)
        assertTrue(prompt.credentials[0].value == keep.credentials[0].value)
        assertTrue(prompt.credentials[1].value == keep.credentials[1].value)
        assertEquals(0, entries.size)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertFalse(vm.isLoading.value)
        assertTrue(events.isEmpty())
    }

    @Test
    fun onCreate_unknownCreationWithoutRequestedSavesReportsErrorAndKeepsForm() = runTest {
        coEvery { createKeyStore(capture(requests)) } throws CancellationException("Creation interrupted")
        val vm = viewModel()
        vm.onSaveStorePasswordClicked(false)
        vm.onSaveKeyPasswordClicked(false)
        vm.onCreate()
        runCurrent()
        assertEquals(
            ErrorCreation("The keystore may or may not have been created, so check the keystore list."),
            events.single(),
        )
        assertFalse(vm.isLoading.value)
        assertNull(vm.credentialPrompt.value)
        assertEquals(0, entries.size)
    }

    @Test
    fun onCreate_cancelledAfterPublicationRecoversBothPasswordsWithoutStartingSaves() = runTest {
        val vm = viewModel()
        coEvery { createKeyStore(capture(requests)) } coAnswers {
            vm.viewModelScope.coroutineContext.cancelChildren()
            success
        }
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        vm.onKeystorePasswordChanged("edited store")
        vm.onKeyPasswordChanged("edited alias")
        runCurrent()

        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertEquals("The keystore was created.", prompt.publicationMessage)
        assertEquals(listOf("Keystore password", "Alias password"), prompt.credentials.map { it.label })
        assertTrue(prompt.credentials[0].value == keep.credentials[0].value)
        assertTrue(prompt.credentials[1].value == keep.credentials[1].value)
        assertEquals(0, entries.size)
        assertTrue(vm.isLoading.value)
        assertTrue(events.isEmpty())
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals(SuccessCreation, events.single())
        assertEquals(1, requests.size)
        assertEquals(0, entries.size)
    }

    @Test
    fun onCreate_cancelledAfterConfirmedStoreSaveRecoversOnlyAliasWithoutRetry() = runTest {
        val vm = viewModel()
        coEvery { addPassword(capture(entries)) } coAnswers {
            vm.viewModelScope.coroutineContext.cancelChildren()
            true
        }
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        vm.onKeyPasswordChanged("edited alias")
        runCurrent()

        assertEquals("release", entries.single().entryName)
        assertTrue(entries.single().password == keep.credentials[0].value)
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertEquals("Alias password", prompt.credentials.single().label)
        assertTrue(prompt.credentials.single().value == keep.credentials[1].value)
        assertTrue(vm.isLoading.value)
        assertTrue(events.isEmpty())
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals(SuccessCreation, events.single())
        assertEquals(1, requests.size)
        assertEquals(1, entries.size)
    }

    @Test
    fun onCreate_childCancellationDuringFirstSaveStillAttemptsSecondSave() = runTest {
        lateinit var storeSave: CompletableDeferred<Boolean>
        val keySave = CompletableDeferred<Boolean>()
        coEvery { addPassword(capture(entries)) } coAnswers {
            if (firstArg<AddPassword.EntryData>().userName == "release") {
                storeSave = CompletableDeferred(parent = currentCoroutineContext().job)
                storeSave.await()
            } else {
                keySave.await()
            }
        }
        val vm = viewModel()
        vm.onCreate()
        runCurrent()
        assertEquals("release", entries.single().entryName)
        val scopeJob = vm.viewModelScope.coroutineContext.job
        val submission = scopeJob.children.single()
        storeSave.cancel()
        runCurrent()

        assertEquals(listOf("release", "release: signing"), entries.map { it.entryName })
        assertTrue(scopeJob.isActive)
        assertTrue(submission.isActive)
        keySave.complete(true)
        runCurrent()
        assertTrue(submission.isCompleted)
        assertFalse(submission.isCancelled)
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertEquals("Keystore password", prompt.credentials.single().label)
        assertTrue(prompt.credentials.single().value == storePassword)
        assertTrue(events.isEmpty())
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals(SuccessCreation, events.single())
        assertEquals(1, requests.size)
        assertEquals(2, entries.size)
    }

    @Test
    fun onCreate_submissionCancellationDuringFirstSaveLeavesBothUnconfirmedOnLiveForm() = runTest {
        coEvery { addPassword(capture(entries)) } coAnswers { awaitCancellation() }
        val vm = viewModel()
        vm.onCreate()
        runCurrent()
        assertEquals("release", entries.single().entryName)
        val scopeJob = vm.viewModelScope.coroutineContext.job
        val submission = scopeJob.children.single()
        vm.onKeystorePasswordChanged("edited store")
        vm.onKeyPasswordChanged("edited alias")
        submission.cancel()
        runCurrent()

        assertTrue(scopeJob.isActive)
        assertTrue(submission.isCancelled)
        assertTrue(submission.isCompleted)
        assertEquals(1, entries.size)
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertTrue(prompt.saveAttempted)
        assertEquals(listOf("Keystore password", "Alias password"), prompt.credentials.map { it.label })
        assertTrue(prompt.credentials[0].value == storePassword)
        assertTrue(prompt.credentials[1].value == keyPassword)
        assertTrue(vm.isLoading.value)
        assertTrue(events.isEmpty())
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals(SuccessCreation, events.single())
        vm.onCreate()
        runCurrent()
        assertEquals(1, requests.size)
        assertEquals(1, entries.size)
    }

    @Test
    fun copyCredential_copiesBothShownValuesEvenAfterRegeneration() = runTest {
        val copied = mutableListOf<String>()
        coEvery { copyToClipboard(capture(copied)) } returns Unit
        val vm = viewModel()
        val keep = submitGenerated(vm)
        vm.onReGenStorePass()
        vm.onReGenKeyPass()
        runCurrent()
        keep.credentials.forEach { vm.copyCredential(it.value) }
        runCurrent()
        assertTrue(copied == keep.credentials.map { it.value })
        assertSame(keep, vm.credentialPrompt.value)
        assertEquals(0, requests.size)
    }

    private fun ViewModelStore.disposeForm(vm: CreateKeyStoreViewModel) {
        clear()
        assertNull(vm.credentialPrompt.value, "Disposal must immediately drop the prompt")
        assertTrue(vm.keystorePassword.value.isEmpty())
        assertTrue(vm.aliasPassword.value.isEmpty())
        assertTrue(vm.password.value.isEmpty())
    }

    @Test
    fun onCreate_disposedDuringKeepPromptDropsSubmission() = runTest {
        val vm = viewModel()
        val store = ViewModelStore().apply { put("form", vm) }
        val keep = submitGenerated(vm)
        store.disposeForm(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertEquals(0, requests.size)
        assertEquals(0, entries.size)
        assertTrue(events.isEmpty())
    }

    @Test
    fun onCreate_disposedAfterPublicationNeverStartsSaving() = runTest {
        val vm = viewModel()
        val store = ViewModelStore().apply { put("form", vm) }
        var disposed = false
        coEvery { createKeyStore(capture(requests)) } coAnswers {
            store.disposeForm(vm)
            disposed = true
            success
        }
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertTrue(disposed, "Disposal must clear the credential state before creation returns")
        assertTrue(requests.single().keystorePassword == keep.credentials[0].value)
        assertTrue(requests.single().aliasPassword == keep.credentials[1].value)
        assertEquals(0, entries.size)
        assertNull(vm.credentialPrompt.value)
        assertTrue(events.isEmpty())
    }

    @Test
    fun onCreate_disposedAfterFirstSaveSkipsSecondSave() = runTest {
        val vm = viewModel()
        val store = ViewModelStore().apply { put("form", vm) }
        var disposed = false
        coEvery { addPassword(capture(entries)) } coAnswers {
            store.disposeForm(vm)
            disposed = true
            true
        }
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertTrue(disposed, "Disposal must clear the credential state before the first insertion returns")
        assertEquals("release", entries.single().entryName)
        assertTrue(entries.single().password == keep.credentials[0].value)
        assertNull(vm.credentialPrompt.value)
        assertTrue(events.isEmpty())
    }

    @Test
    fun onCreate_disposedDuringFirstSaveDoesNotResumeOrPrompt() = runTest {
        val vm = viewModel()
        val store = ViewModelStore().apply { put("form", vm) }
        val result = CompletableDeferred<Boolean>()
        coEvery { addPassword(capture(entries)) } coAnswers { result.await() }
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertEquals(1, entries.size)
        store.disposeForm(vm)
        result.complete(false)
        runCurrent()
        assertEquals(1, entries.size)
        assertNull(vm.credentialPrompt.value)
        assertTrue(events.isEmpty())
    }

    @Test
    fun onCreate_disposedDuringUnconfirmedPromptDropsBothPasswordsAndContinuation() = runTest {
        val vm = viewModel()
        val store = ViewModelStore().apply { put("form", vm) }
        coEvery { addPassword(capture(entries)) } returns false
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        store.disposeForm(vm)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertTrue(events.isEmpty())
        assertEquals(2, entries.size)
    }
}
