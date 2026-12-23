package ai.passman.viewmodel.pgp.keys

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.password.AddPassword
import ai.passman.domain.pgp.CreatePgpKeyPair
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.domain.pgp.repository.PgpRepository
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.viewmodel.credential.CredentialPrompt
import ai.passman.viewmodel.credential.CredentialSubmission
import ai.passman.viewmodel.credential.SubmittedCredential
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.ErrorMessage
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
import kotlin.time.Clock
import kotlin.time.Instant
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class PgpAddKeyCredentialTest {
    private val createPgpKey: CreatePgpKeyPair = mockk()
    private val addPassword: AddPassword = mockk()
    private val copyToClipboard: CopyToClipboard = mockk()
    private val requests = mutableListOf<CreatePgpKeyPair.CreatePgpKey>()
    private val entries = mutableListOf<AddPassword.EntryData>()
    private val partial = Outcome.Error("Key created, public file missing", PgpFailure.PublicKeyFileNotWritten)
    private val unknownCreation = "Passman could not confirm whether the key was created, so check the key list."
    private val typedPassword = "typed-password-A"
    private var nowMillis = 1_800_000_000_000L
    private val clock = object : Clock {
        override fun now() = Instant.fromEpochMilliseconds(nowMillis)
    }

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(StandardTestDispatcher())
        coEvery { createPgpKey(capture(requests)) } returns Outcome.Success("created")
        coEvery { addPassword(capture(entries)) } returns true
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun viewModel(save: Boolean = true, create: CreatePgpKeyPair = createPgpKey) = PgpAddKeyViewModel(
        create, addPassword, copyToClipboard, clock,
    ).apply {
        onNameChange("Ada")
        onEmailChange("ada@example.com")
        onSavePasswordClicked(save)
    }

    @Test
    fun createPgpKey_savesSubmittedCredentialDespiteEditsDuringCreation() = runTest {
        val result = CompletableDeferred<Outcome<String>>()
        coEvery { createPgpKey(capture(requests)) } coAnswers { result.await() }
        val vm = viewModel()
        vm.onPasswordTyped(typedPassword)
        runCurrent()

        vm.onCreateSubkeyClick()
        runCurrent()
        assertEquals(1, requests.size, "Key creation must be in progress before editing the form")
        vm.onNameChange("Grace")
        vm.onEmailChange("grace@example.com")
        vm.onReGenPass()
        vm.onSavePasswordClicked(false)
        runCurrent()
        assertTrue(vm.password.value != typedPassword, "Regeneration must change the form password")
        result.complete(Outcome.Success("created"))
        runCurrent()

        assertEquals(1, entries.size, "Unticking save during creation must not cancel the requested insertion")
        val entry = entries.single()
        assertEquals("Ada PGP Key", entry.entryName, "The entry must use the submitted name")
        assertEquals("ada@example.com", entry.userName, "The entry must use the submitted email")
        assertTrue(entry.password == typedPassword, "The entry must use the password submitted for key creation")
    }

    @Test
    fun createPgpKey_unconfirmedSaveDoesNotNavigateBack() = runTest {
        coEvery { addPassword(capture(entries)) } returns false
        val vm = viewModel()
        vm.onPasswordTyped(typedPassword)
        vm.onCreateSubkeyClick()
        runCurrent()

        assertEquals(1, entries.size, "An unconfirmed insertion must not be retried automatically")
        val events = generateSequence { vm.navigation.tryReceive().getOrNull() }
        assertFalse(events.contains(Back), "An unconfirmed password save must keep the form open")
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertTrue(prompt.credentials.single().value == typedPassword)
    }

    @Test
    fun createPgpKey_falseSaveRequiresAcknowledgement() = runTest {
        checkUnconfirmedSave { complete(false) }
    }

    @Test
    fun createPgpKey_thrownSaveRequiresAcknowledgement() = runTest {
        checkUnconfirmedSave { completeExceptionally(IllegalStateException("Permission change failed")) }
    }

    @Test
    fun createPgpKey_interruptedSaveWithActiveFormRequiresAcknowledgement() = runTest {
        checkUnconfirmedSave { completeExceptionally(CancellationException("Insertion interrupted")) }
    }

    private fun TestScope.checkUnconfirmedSave(finish: CompletableDeferred<Boolean>.() -> Unit) {
        val result = CompletableDeferred<Boolean>()
        coEvery { addPassword(capture(entries)) } coAnswers { result.await() }
        val vm = viewModel()
        val keep = submitGenerated(vm)
        val generated = keep.credentials.single().value
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertEquals(1, entries.size, "The insertion must be in progress before regeneration")
        vm.onReGenPass()
        runCurrent()
        assertTrue(vm.password.value != generated)
        result.finish()
        runCurrent()

        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertTrue(prompt.credentials.single().value == generated, "Recovery must show the original key password")
        assertTrue(prompt.saveAttempted)
        assertTrue(prompt.publicationMessage.contains("key was created"))
        assertTrue(vm.creationBlocked.value)
        assertFalse(vm.isLoading.value)
        vm.cancelCredentialPrompt()
        vm.onCreateSubkeyClick()
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertSame(prompt, vm.credentialPrompt.value, "Only an explicit acknowledgement may close recovery")
        assertNull(vm.navigation.tryReceive().getOrNull(), "An unconfirmed password save must keep the form open")

        vm.confirmCredentialPrompt(prompt)
        vm.confirmCredentialPrompt(prompt)
        vm.onCreateSubkeyClick()
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
        assertNull(vm.navigation.tryReceive().getOrNull())
        assertEquals(1, requests.size, "Acknowledgement must not recreate the key")
        assertEquals(1, entries.size, "An unconfirmed insertion must not be retried automatically")
        assertTrue(requests.single().password == generated && entries.single().password == generated)
    }

    @Test
    fun createPgpKey_publicFileFailureStillSavesSubmittedPassword() = runTest {
        coEvery { createPgpKey(capture(requests)) } returns partial
        val vm = viewModel()
        vm.onPasswordTyped(typedPassword)
        runCurrent()
        vm.onCreateSubkeyClick()
        runCurrent()

        assertEquals(1, entries.size, "The secret key was written, so its password must still be saved exactly once")
        assertTrue(entries.single().password == typedPassword, "The entry must use the submitted secret key password")
        checkPartialPublication(vm)
    }

    @Test
    fun createPgpKey_publicFileFailureReportsMissingFileAfterSaveAcknowledgement() = runTest {
        coEvery { createPgpKey(capture(requests)) } returns partial
        coEvery { addPassword(capture(entries)) } returns false
        val vm = viewModel()
        vm.onPasswordTyped(typedPassword)
        runCurrent()
        vm.onCreateSubkeyClick()
        runCurrent()

        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertTrue(prompt.publicationMessage.contains("public key file is missing"))
        assertTrue(prompt.credentials.single().value == typedPassword)
        assertTrue(vm.creationBlocked.value)
        assertNull(vm.navigation.tryReceive().getOrNull())
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals(1, entries.size)
        checkPartialPublication(vm)
    }

    @Test
    fun createPgpKey_publicFileFailureWithoutSaveSkipsInsertion() = runTest {
        coEvery { createPgpKey(capture(requests)) } returns partial
        val vm = viewModel(save = false)
        vm.onPasswordTyped(typedPassword)
        runCurrent()
        vm.onCreateSubkeyClick()
        runCurrent()

        assertEquals(0, entries.size)
        checkPartialPublication(vm)
    }

    private fun checkPartialPublication(vm: PgpAddKeyViewModel) {
        assertNull(vm.credentialPrompt.value)
        assertTrue(vm.creationBlocked.value)
        assertFalse(vm.isLoading.value)
        assertEquals(ErrorMessage(partial.message), vm.navigation.tryReceive().getOrNull())
        assertNull(vm.navigation.tryReceive().getOrNull(), "The form must stay open after partial publication")
        assertEquals(1, requests.size)
    }

    @Test
    fun createPgpKey_generatedPasswordRequiresAcknowledgementWithSaveChecked() = runTest {
        checkGeneratedPasswordRequiresAcknowledgement(save = true)
    }

    @Test
    fun createPgpKey_generatedPasswordRequiresAcknowledgementWithSaveUnchecked() = runTest {
        checkGeneratedPasswordRequiresAcknowledgement(save = false)
    }

    private fun TestScope.submitGenerated(vm: PgpAddKeyViewModel): CredentialPrompt.KeepBeforeCreating {
        vm.onReGenPass()
        runCurrent()
        val generated = vm.password.value
        assertTrue(generated.isNotEmpty(), "The form must contain a generated password")
        vm.onCreateSubkeyClick()
        runCurrent()
        assertEquals(0, requests.size, "Creation must wait for acknowledgement of the generated password")
        assertEquals(0, entries.size, "The vault must not be changed before creation")
        val prompt = assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        assertTrue(prompt.credentials.single().value == generated, "The user must see the submitted password")
        return prompt
    }

    private fun TestScope.checkGeneratedPasswordRequiresAcknowledgement(save: Boolean) {
        val vm = viewModel(save)
        val prompt = submitGenerated(vm)
        val generated = prompt.credentials.single().value
        vm.confirmCredentialPrompt(prompt)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals(1, requests.size)
        assertTrue(requests.single().password == generated)
        assertEquals(if (save) 1 else 0, entries.size)
        if (save) assertTrue(entries.single().password == generated)
        assertNull(vm.credentialPrompt.value)
        assertTrue(vm.creationBlocked.value)
        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
    }

    @Test
    fun createPgpKey_cancelKeepsFormAndDoesNotAcknowledgePassword() = runTest {
        val vm = viewModel()
        val prompt = submitGenerated(vm)
        vm.cancelCredentialPrompt()
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertFalse(vm.isLoading.value)
        assertTrue(vm.password.value == prompt.credentials.single().value)
        assertEquals("Ada", vm.nameState.value)
        assertEquals("ada@example.com", vm.emailState.value)
        assertTrue(vm.isSavePassToListChecked.value)
        vm.onCreateSubkeyClick()
        runCurrent()
        assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        assertEquals(0, requests.size)
        assertEquals(0, entries.size)
    }

    @Test
    fun createPgpKey_regenerationDuringCreationCannotReplaceAcknowledgedPassword() = runTest {
        val result = CompletableDeferred<Outcome<String>>()
        coEvery { createPgpKey(capture(requests)) } coAnswers { result.await() }
        val vm = viewModel()
        val prompt = submitGenerated(vm)
        val generated = prompt.credentials.single().value
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals(1, requests.size)
        assertEquals(0, entries.size)
        vm.onReGenPass()
        runCurrent()
        assertTrue(vm.password.value != generated)
        result.complete(Outcome.Success("created"))
        runCurrent()
        assertTrue(requests.single().password == generated, "The key must use the acknowledged password")
        assertTrue(entries.single().password == generated, "The vault must receive the same password as the key")
    }

    @Test
    fun createPgpKey_editsAndSecondSubmitDuringPromptCannotReplaceSnapshot() = runTest {
        val vm = viewModel()
        vm.onExpirationEnabled(true)
        val expiry = nowMillis + 86_400_000L
        vm.onDateSelected(expiry)
        val prompt = submitGenerated(vm)
        val generated = prompt.credentials.single().value
        nowMillis = expiry + 1_000L
        vm.onNameChange("Grace")
        vm.onEmailChange("grace@example.com")
        vm.onAlgorithmSelected(PgpKeyAlgorithm.ED25519)
        vm.onDateSelected(expiry + 86_400_000L)
        vm.onExpirationEnabled(false)
        vm.onReGenPass()
        vm.onSavePasswordClicked(false)
        runCurrent()
        vm.onCreateSubkeyClick()
        runCurrent()
        assertSame(prompt, vm.credentialPrompt.value)
        assertEquals(0, requests.size)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()

        val request = requests.single()
        assertEquals("Ada", request.name)
        assertEquals("ada@example.com", request.email)
        assertEquals(PgpKeyAlgorithm.RSA_ENCRYPT, request.algorithm)
        assertEquals(4096, request.length)
        assertEquals(86_400L, request.expirationSeconds, "Waiting past expiry must not create a non-expiring key")
        assertTrue(request.password == generated)
        val entry = entries.single()
        assertEquals("Ada PGP Key", entry.entryName)
        assertEquals("ada@example.com", entry.userName)
        assertTrue(entry.password == generated)
    }

    @Test
    fun createPgpKey_returningToPublishedIdentityBlocksCreationAgain() = runTest {
        coEvery { createPgpKey(capture(requests)) } returns partial
        val vm = viewModel()
        vm.onPasswordTyped(typedPassword)
        vm.onCreateSubkeyClick()
        runCurrent()
        assertTrue(vm.creationBlocked.value)
        vm.onNameChange("Alice")
        assertFalse(vm.creationBlocked.value)
        vm.onNameChange("Ada")
        assertTrue(vm.creationBlocked.value)
        vm.onCreateSubkeyClick()
        runCurrent()
        assertEquals(1, requests.size, "Restoring Ada must not recreate the published key")
        assertEquals(1, entries.size)

        vm.onEmailChange("work@example.com")
        assertFalse(vm.creationBlocked.value)
        vm.onEmailChange("ada@example.com")
        assertTrue(vm.creationBlocked.value)
        vm.onAlgorithmSelected(PgpKeyAlgorithm.ED25519)
        assertFalse(vm.creationBlocked.value)
        vm.onCreateSubkeyClick()
        runCurrent()
        assertTrue(vm.creationBlocked.value)
        vm.onAlgorithmSelected(PgpKeyAlgorithm.RSA_ENCRYPT)
        assertTrue(vm.creationBlocked.value, "Publishing a second identity must not forget the first")
    }

    @Test
    fun createPgpKey_cancelledAfterPublicationRecoversWithoutStartingSave() = runTest {
        val vm = viewModel()
        coEvery { createPgpKey(capture(requests)) } coAnswers {
            vm.viewModelScope.coroutineContext.cancelChildren()
            Outcome.Success("created")
        }
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        checkCancelledSave(vm, keep.credentials.single().value, attempts = 0)
    }

    @Test
    fun createPgpKey_cancelledDuringSaveRecoversWithoutRetry() = runTest {
        val vm = viewModel()
        coEvery { addPassword(capture(entries)) } coAnswers { awaitCancellation() }
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertEquals(1, entries.size, "The requested insertion must be suspended")
        vm.onReGenPass()
        runCurrent()
        assertTrue(vm.password.value != keep.credentials.single().value)
        vm.viewModelScope.coroutineContext.cancelChildren()
        runCurrent()
        checkCancelledSave(vm, keep.credentials.single().value, attempts = 1)
    }

    private fun TestScope.checkCancelledSave(vm: PgpAddKeyViewModel, original: String, attempts: Int) {
        assertFalse(vm.isLoading.value)
        assertTrue(vm.creationBlocked.value, "Cancellation must not discard a published identity")
        assertEquals(attempts, entries.size)
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertTrue(prompt.credentials.single().value == original, "Recovery must show the original password")
        assertNull(vm.navigation.tryReceive().getOrNull())
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
        assertNull(vm.credentialPrompt.value)
        assertEquals(attempts, entries.size, "Acknowledgement must not start another insertion")
        assertEquals(1, requests.size)
    }

    @Test
    fun saveAfterPublication_cancellationIncludesInterruptedAndUnstartedSavesOnly() = runTest {
        val submission = CredentialSubmission(addPassword, copyToClipboard)
        val credentials = listOf("First", "Second", "Third").map { label ->
            val entry = AddPassword.EntryData(label, "", typedPassword, "", "")
            SubmittedCredential(label, typedPassword, generated = false, entry = entry)
        }
        coEvery { addPassword(capture(entries)) } coAnswers {
            if (firstArg<AddPassword.EntryData>().entryName == "Second") awaitCancellation()
            true
        }
        var completed = false
        val job = launch {
            submission.saveAfterPublication(credentials, "Key created") { completed = true }
        }
        runCurrent()
        assertEquals(2, entries.size)
        job.cancel()
        runCurrent()
        assertEquals(listOf("First", "Second"), entries.map { it.entryName })
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(submission.prompt.value)
        assertEquals(listOf("Second", "Third"), prompt.credentials.map { it.label })
        assertFalse(completed)
        submission.confirm(prompt)
        assertTrue(completed)
        assertEquals(2, entries.size)
    }

    @Test
    fun createPgpKey_cancelledBeforeCreationReturnsTreatsPublicationAsUnknown() = runTest {
        coEvery { createPgpKey(capture(requests)) } coAnswers { awaitCancellation() }
        val vm = viewModel()
        vm.onPasswordTyped(typedPassword)
        vm.onCreateSubkeyClick()
        runCurrent()
        assertEquals(1, requests.size)
        vm.viewModelScope.coroutineContext.cancelChildren()
        runCurrent()

        checkUnknownCreation(vm, typedPassword)
        assertTrue(vm.password.value == typedPassword)
    }

    @Test
    fun createPgpKey_cancelledDuringKeyCreatedEventKeepsOriginalPasswordAndBlocksDuplicate() = runTest {
        val repository = mockk<PgpRepository>()
        val events = mockk<PgpEventPersistence>()
        val passwords = mutableListOf<String>()
        val updating = CompletableDeferred<Unit>()
        coEvery {
            repository.createPgpKey(any(), any(), capture(passwords), any(), any(), any())
        } returns Outcome.Success("created")
        coEvery { events.update(PgpEvent.KeyCreated) } coAnswers {
            updating.complete(Unit)
            awaitCancellation()
        }
        val vm = viewModel(create = CreatePgpKeyPair(repository, events))
        val keep = submitGenerated(vm)
        val original = keep.credentials.single().value
        assertEquals(0, passwords.size)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        assertTrue(updating.isCompleted, "The key must be written and its event still pending")
        assertTrue(passwords.single() == original)
        vm.onReGenPass()
        runCurrent()
        assertTrue(vm.password.value != original)
        vm.viewModelScope.coroutineContext.cancelChildren()
        runCurrent()

        checkUnknownCreation(vm, original)
        vm.onPasswordTyped(original)
        vm.onCreateSubkeyClick()
        runCurrent()
        assertEquals(1, passwords.size, "A lost event must not cause another repository write")
        assertNull(vm.credentialPrompt.value)
        assertEquals(0, entries.size)
    }

    private fun TestScope.checkUnknownCreation(vm: PgpAddKeyViewModel, original: String) {
        assertTrue(vm.creationBlocked.value, "A key with this identity may already exist")
        assertFalse(vm.isLoading.value)
        assertEquals(0, entries.size, "Unknown publication must not start an insertion")
        val prompt = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        assertEquals(unknownCreation, prompt.publicationMessage)
        assertFalse(prompt.saveAttempted, "Nothing was sent to the password list, so the prompt must not suggest it was")
        assertTrue(prompt.credentials.single().value == original)
        assertNull(vm.navigation.tryReceive().getOrNull())
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertNull(vm.navigation.tryReceive().getOrNull(), "Acknowledgement must keep the form open")
        assertTrue(vm.creationBlocked.value)
        assertEquals(0, entries.size)
    }

    @Test
    fun createPgpKey_throwWithoutSaveReportsUnknownPublicationAndBlocksDuplicate() = runTest {
        coEvery { createPgpKey(capture(requests)) } throws IllegalStateException("Event failed")
        val vm = viewModel(save = false)
        vm.onPasswordTyped(typedPassword)
        vm.onCreateSubkeyClick()
        runCurrent()

        assertEquals(ErrorMessage(unknownCreation), vm.navigation.tryReceive().getOrNull())
        assertNull(vm.credentialPrompt.value)
        assertFalse(vm.isLoading.value)
        assertTrue(vm.creationBlocked.value)
        vm.onNameChange("Alice")
        assertFalse(vm.creationBlocked.value)
        vm.onNameChange("Ada")
        assertTrue(vm.creationBlocked.value)
        vm.onCreateSubkeyClick()
        runCurrent()
        assertNull(vm.navigation.tryReceive().getOrNull())
        assertEquals(1, requests.size)
        assertEquals(0, entries.size)
    }

    @Test
    fun createPgpKey_disposedDuringKeepPromptDropsSubmission() = runTest {
        val vm = viewModel()
        val store = ViewModelStore().apply { put("form", vm) }
        val prompt = submitGenerated(vm)
        store.clear()
        assertNull(vm.credentialPrompt.value, "Disposing the form must drop the password it was showing")
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertTrue(vm.password.value.isEmpty())
        assertEquals(0, requests.size)
        assertEquals(0, entries.size)
    }

    @Test
    fun createPgpKey_disposedAfterPublicationNeverStartsInsertion() = runTest {
        val vm = viewModel()
        val store = ViewModelStore().apply { put("form", vm) }
        coEvery { createPgpKey(capture(requests)) } coAnswers {
            store.clear()
            Outcome.Success("created")
        }
        val prompt = submitGenerated(vm)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertTrue(requests.single().password == prompt.credentials.single().value)
        assertEquals(0, entries.size, "Disposal after publication must stop the insertion")
        assertNull(vm.credentialPrompt.value)
        assertTrue(vm.password.value.isEmpty())
        assertNull(vm.navigation.tryReceive().getOrNull())
    }

    @Test
    fun createPgpKey_disposedDuringSaveDoesNotRetryOrPrompt() = runTest {
        val vm = viewModel()
        val store = ViewModelStore().apply { put("form", vm) }
        val result = CompletableDeferred<Boolean>()
        coEvery { addPassword(capture(entries)) } coAnswers { result.await() }
        val prompt = submitGenerated(vm)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals(1, entries.size)
        assertTrue(requests.single().password == prompt.credentials.single().value)
        store.clear()
        runCurrent()
        assertFalse(vm.isLoading.value, "Disposal must cancel the suspended save")
        result.complete(false)
        runCurrent()
        assertEquals(1, entries.size)
        assertNull(vm.credentialPrompt.value)
        assertTrue(vm.password.value.isEmpty())
        assertNull(vm.navigation.tryReceive().getOrNull())
    }

    @Test
    fun createPgpKey_disposedDuringRecoveryDropsUnconfirmedPassword() = runTest {
        val vm = viewModel()
        val store = ViewModelStore().apply { put("form", vm) }
        coEvery { addPassword(capture(entries)) } returns false
        val keep = submitGenerated(vm)
        vm.confirmCredentialPrompt(keep)
        runCurrent()
        val recovery = assertIs<CredentialPrompt.SaveUnconfirmed>(vm.credentialPrompt.value)
        store.clear()
        assertNull(vm.credentialPrompt.value, "Disposing the form must drop the password it was showing")
        vm.confirmCredentialPrompt(recovery)
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertTrue(vm.password.value.isEmpty())
        assertEquals(1, entries.size)
        assertNull(vm.navigation.tryReceive().getOrNull())
    }

    @Test
    fun createPgpKey_retryAfterFailureReusesAcknowledgement() = runTest {
        coEvery { createPgpKey(capture(requests)) } returns
            Outcome.Error("Disk full", PgpFailure.GeneralPgpError("Disk full")) andThen Outcome.Success("created")
        val vm = viewModel()
        val prompt = submitGenerated(vm)
        vm.confirmCredentialPrompt(prompt)
        runCurrent()
        assertEquals(ErrorMessage("Disk full"), vm.navigation.tryReceive().getOrNull())
        assertEquals(0, entries.size)
        assertFalse(vm.creationBlocked.value)
        vm.onCreateSubkeyClick()
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        assertEquals(2, requests.size)
        assertTrue(requests.all { it.password == prompt.credentials.single().value })
        assertEquals(1, entries.size)
        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
    }

    @Test
    fun copyCredential_copiesShownValueAfterRegeneration() = runTest {
        val copied = mutableListOf<String>()
        coEvery { copyToClipboard(capture(copied)) } returns Unit
        val vm = viewModel()
        val prompt = submitGenerated(vm)
        val generated = vm.password.value
        vm.onReGenPass()
        runCurrent()
        assertTrue(vm.password.value != generated)
        vm.copyCredential(prompt.credentials.single().value)
        runCurrent()
        assertTrue(copied.single() == generated, "Copy must use the password shown in the prompt")
        assertSame(prompt, vm.credentialPrompt.value)
    }

    @Test
    fun copyCredential_failureKeepsPromptAndClearsOnSuccessOrDismissal() = runTest {
        val busy = IllegalStateException("Clipboard busy")
        coEvery { copyToClipboard(any()) } throws busy andThen Unit andThenThrows busy
        val vm = viewModel()
        val prompt = submitGenerated(vm)
        val value = prompt.credentials.single().value
        vm.copyCredential(value)
        runCurrent()
        assertTrue(vm.copyFailed.value)
        assertSame(prompt, vm.credentialPrompt.value)
        vm.copyCredential(value)
        runCurrent()
        assertFalse(vm.copyFailed.value, "A successful copy must clear the failure notice")
        assertSame(prompt, vm.credentialPrompt.value)
        vm.copyCredential(value)
        runCurrent()
        assertTrue(vm.copyFailed.value)
        vm.cancelCredentialPrompt()
        assertFalse(vm.copyFailed.value, "The copy notice must disappear with its prompt")
        assertNull(vm.credentialPrompt.value)
        assertEquals(0, requests.size)
    }

    @Test
    fun copyCredential_cancelledCopyDoesNotShowFailure() = runTest {
        val copied = mutableListOf<String>()
        coEvery { copyToClipboard(capture(copied)) } throws CancellationException("Copy cancelled")
        val vm = viewModel()
        val prompt = submitGenerated(vm)
        val value = prompt.credentials.single().value
        vm.copyCredential(value)
        runCurrent()
        assertTrue(copied == listOf(value))
        assertFalse(vm.copyFailed.value)
        assertSame(prompt, vm.credentialPrompt.value)
    }

    @Test
    fun onPasswordTyped_submitsLatestTypedValueWithoutPromptBeforeDispatch() = runTest {
        val vm = viewModel()
        vm.onAlgorithmSelected(PgpKeyAlgorithm.ECDSA_ECDH)
        vm.onLengthSelected("384")
        vm.onPasswordTyped("typed")
        vm.onPasswordTyped(typedPassword)
        vm.onCreateSubkeyClick()
        vm.onPasswordTyped("later edit")
        vm.onSavePasswordClicked(false)
        vm.onNameChange("Grace")
        vm.onEmailChange("grace@example.com")
        vm.onAlgorithmSelected(PgpKeyAlgorithm.ED25519)
        runCurrent()
        assertNull(vm.credentialPrompt.value)
        val request = requests.single()
        assertEquals("Ada", request.name)
        assertEquals("ada@example.com", request.email)
        assertEquals(PgpKeyAlgorithm.ECDSA_ECDH, request.algorithm)
        assertEquals(384, request.length)
        assertTrue(request.password == typedPassword)
        assertTrue(entries.single().password == typedPassword)
    }

    @Test
    fun onPasswordTyped_editingGeneratedPasswordStillRequiresAcknowledgement() = runTest {
        val vm = viewModel()
        vm.onReGenPass()
        runCurrent()
        val edited = vm.password.value + "!"
        vm.onPasswordTyped(edited)
        vm.onCreateSubkeyClick()
        runCurrent()
        val prompt = assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        assertTrue(prompt.credentials.single().value == edited)
        assertEquals(0, requests.size)
    }

    @Test
    fun onPasswordTyped_undoAfterClearingGeneratedPasswordStillPrompts() = runTest {
        val vm = viewModel()
        vm.onReGenPass()
        runCurrent()
        checkUndoRequiresAcknowledgement(vm)
    }

    @Test
    fun onPasswordTyped_undoAfterClearingEditedGeneratedPasswordStillPrompts() = runTest {
        val vm = viewModel()
        vm.onReGenPass()
        runCurrent()
        vm.onPasswordTyped(vm.password.value + "!")
        checkUndoRequiresAcknowledgement(vm)
    }

    @Test
    fun onPasswordTyped_restoringFirstGeneratedPasswordAfterRegenerationStillPrompts() = runTest {
        val vm = viewModel()
        vm.onReGenPass()
        runCurrent()
        val first = vm.password.value
        vm.onReGenPass()
        runCurrent()
        assertTrue(vm.password.value != first)
        checkUndoRequiresAcknowledgement(vm, first)
    }

    private fun TestScope.checkUndoRequiresAcknowledgement(vm: PgpAddKeyViewModel, restored: String = vm.password.value) {
        vm.onPasswordTyped("")
        vm.onPasswordTyped(restored)
        vm.onCreateSubkeyClick()
        runCurrent()
        val prompt = assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        assertTrue(prompt.credentials.single().value == restored)
        assertEquals(0, requests.size, "Undo must not bypass acknowledgement")
    }

    @Test
    fun onPasswordTyped_newPasswordAfterClearingGeneratedPasswordStillPrompts() = runTest {
        val vm = viewModel()
        vm.onReGenPass()
        runCurrent()
        vm.onPasswordTyped("")
        vm.onPasswordTyped(typedPassword)
        vm.onCreateSubkeyClick()
        runCurrent()
        val prompt = assertIs<CredentialPrompt.KeepBeforeCreating>(vm.credentialPrompt.value)
        assertTrue(prompt.credentials.single().value == typedPassword)
        assertEquals(0, requests.size)
    }
}
