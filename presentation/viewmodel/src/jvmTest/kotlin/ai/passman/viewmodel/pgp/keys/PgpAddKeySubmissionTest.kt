package ai.passman.viewmodel.pgp.keys

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.AddSubKey
import ai.passman.domain.pgp.CreatePgpKeyPair
import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.viewvo.navigation.ErrorMessage
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class PgpAddKeySubmissionTest {
    private val getPgpKey: GetPgpKey = mockk()
    private val addSubKey: AddSubKey = mockk()

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(StandardTestDispatcher())
        coEvery { getPgpKey.invoke(42L) } returns mockk<PgpKeyPair>()
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun onCreateSubkeyClick_ignoresSecondClickAndAllowsCorrectedRetry() = runTest {
        val requests = mutableListOf<AddSubKey.AddSubKeyRequest>()
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { addSubKey.invoke(capture(requests)) } coAnswers { result.await() }
        val vm = PgpAddSubKeyViewModel(42L, getPgpKey, addSubKey)
        backgroundScope.launch { vm.navigation.receiveAsFlow().collect() }
        vm.onPasswordChanged("typo")
        runCurrent()

        vm.onCreateSubkeyClick()
        val loadingBeforeDispatch = vm.isLoading.value
        vm.onCreateSubkeyClick()
        runCurrent()
        val pending = requests.size
        result.complete(Outcome.Error("Wrong password", PgpFailure.WrongPassword))
        runCurrent()

        vm.onPasswordChanged("corrected")
        runCurrent()
        vm.onCreateSubkeyClick()
        runCurrent()
        assertEquals(1, pending, "Two clicks must start only one subkey creation")
        assertTrue(loadingBeforeDispatch, "Subkey creation must mark itself busy before dispatch")
        assertEquals(listOf("typo", "corrected"), requests.map { it.password }, "A failed subkey must allow a corrected retry")
    }

    @Test
    fun addSubKey_clearsLoadingWhenCreationThrows() = runTest {
        coEvery { addSubKey.invoke(any()) } throws CreationFailure()
        val vm = PgpAddSubKeyViewModel(42L, getPgpKey, addSubKey)
        runCurrent()

        submitInChildScope(vm, vm::onCreateSubkeyClick)

        coVerify(exactly = 1) { addSubKey.invoke(any()) }
        assertFalse(vm.isLoading.value, "A thrown subkey creation failure must clear loading")
        val error = vm.navigation.tryReceive().getOrNull()
        assertTrue(error is ErrorMessage && error.message.isNotBlank(), "A thrown subkey failure must be visible")
    }

    @Test
    fun createPgpKey_clearsLoadingWhenCreationThrows() = runTest {
        val createPgpKey = mockk<CreatePgpKeyPair>()
        coEvery { createPgpKey.invoke(any()) } throws CreationFailure()
        val vm = PgpAddKeyViewModel(createPgpKey, mockk(), mockk())
        runCurrent()

        submitInChildScope(vm, vm::onCreateSubkeyClick)

        coVerify(exactly = 1) { createPgpKey.invoke(any()) }
        assertFalse(vm.isLoading.value, "A thrown key creation failure must clear loading")
        val error = vm.navigation.tryReceive().getOrNull()
        assertTrue(error is ErrorMessage && error.message.isNotBlank(), "A thrown key failure must be visible")
    }

    @Test
    fun createPgpKey_publicFileFailureKeepsPasswordAndBlocksDuplicateUntilIdentityChanges() = runTest {
        val create = mockk<CreatePgpKeyPair>()
        val message = "Key created, public file missing"
        coEvery { create(any()) } returns Outcome.Error(message, PgpFailure.PublicKeyFileNotWritten)
        val vm = PgpAddKeyViewModel(create, mockk(), mockk())
        vm.onNameChange("Ada")
        vm.onEmailChange("ada@example.com")
        vm.onReGenPass()
        runCurrent()
        val generated = vm.password.value
        assertTrue(generated.isNotEmpty(), "The form should contain a generated password before creation")

        vm.onCreateSubkeyClick()
        vm.confirmCredentialPrompt(checkNotNull(vm.credentialPrompt.value))
        runCurrent()
        assertEquals(ErrorMessage(message), vm.navigation.tryReceive().getOrNull(), "The partial write must be reported")
        assertNull(vm.navigation.tryReceive().getOrNull(), "The generated password must remain accessible on the form")
        assertTrue(generated == vm.password.value, "A missing public file must preserve the generated password")
        assertFalse(vm.isLoading.value, "The key has finished generating")
        assertTrue(vm.creationBlocked.value, "An existing key must disable duplicate creation")

        vm.onNameChange("Ada")
        vm.onEmailChange("ada@example.com")
        vm.onAlgorithmSelected(PgpKeyAlgorithm.RSA_ENCRYPT)
        vm.onLengthSelected("3072")
        vm.onExpirationEnabled(true)
        vm.onPasswordTyped("edited")
        runCurrent()
        vm.onCreateSubkeyClick()
        runCurrent()
        coVerify(exactly = 1) { create(any()) }
        assertTrue(vm.creationBlocked.value, "Only changing name, email or algorithm should allow another key")

        vm.onNameChange("Alice")
        runCurrent()
        vm.onCreateSubkeyClick()
        vm.confirmCredentialPrompt(checkNotNull(vm.credentialPrompt.value))
        runCurrent()
        vm.onEmailChange("alice@example.com")
        runCurrent()
        vm.onCreateSubkeyClick()
        runCurrent()
        vm.onAlgorithmSelected(PgpKeyAlgorithm.ED25519)
        runCurrent()
        vm.onCreateSubkeyClick()
        runCurrent()
        coVerify(exactly = 4) { create(any()) }
    }

    @Test
    fun addSubKey_missingKeyReportsOnLoadAndSubmission() = runTest {
        coEvery { getPgpKey(42L) } returns null
        val vm = PgpAddSubKeyViewModel(42L, getPgpKey, addSubKey)
        runCurrent()
        assertEquals("This key could not be found", vm.keyError.value, "A missing key must explain the empty form")
        vm.onCreateSubkeyClick()
        runCurrent()
        assertEquals(
            ErrorMessage("This key could not be found"), vm.navigation.tryReceive().getOrNull(),
            "Adding a subkey without a loaded key must report the problem",
        )
        assertFalse(vm.isLoading.value, "A missing key must release the button")
        coVerify(exactly = 0) { addSubKey(any()) }
    }

    private class CreationFailure : RuntimeException()

    private suspend fun submitInChildScope(vm: ViewModel, submit: () -> Unit) {
        // Make the launch a child so its exception reaches this call instead of the JVM handler.
        try {
            coroutineScope {
                mockkStatic(ViewModel::viewModelScope) {
                    every { vm.viewModelScope } returns this@coroutineScope
                    submit()
                }
            }
        } catch (_: CreationFailure) {
            // The view model may also handle this failure itself.
        }
    }
}
