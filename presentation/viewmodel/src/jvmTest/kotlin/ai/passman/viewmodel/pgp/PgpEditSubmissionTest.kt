package ai.passman.viewmodel.pgp

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.DeletePgpKey
import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.ModifySubKey
import ai.passman.domain.pgp.UpdateUserId
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.SubKeyAction
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.pgp.model.UserIdAction
import ai.passman.viewmodel.pgp.keys.DeleteKeyViewModel
import ai.passman.viewmodel.pgp.keys.ModifyPgpSubkeyViewModel
import ai.passman.viewmodel.pgp.keys.PgpKeyEditViewModel
import ai.passman.viewmodel.pgp.userid.add.AddUserIdViewModel
import ai.passman.viewmodel.pgp.userid.remove.RemoveUserIdViewModel
import ai.passman.viewvo.navigation.Back
import androidx.lifecycle.viewModelScope
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class PgpEditSubmissionTest {
    private val getPgpKey: GetPgpKey = mockk()
    private val updateUserId: UpdateUserId = mockk()
    private val modifySubKey: ModifySubKey = mockk()
    private val user = UserId("Ada", "ada@example.com", isRevoked = false)
    private val result = CompletableDeferred<Outcome<Unit>>()

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(StandardTestDispatcher())
        val key = mockk<PgpKeyPair>(relaxed = true)
        every { key.publicKey.userIds } returns listOf(user)
        coEvery { getPgpKey.invoke(42L) } returns key
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun onCreateClick_ignoresSecondClickAndAllowsCorrectedRetry() = runTest {
        val requests = mutableListOf<UpdateUserId.UpdateUserIdRequest>()
        coEvery { updateUserId.invoke(capture(requests)) } coAnswers { result.await() }
        val vm = AddUserIdViewModel(42L, getPgpKey, updateUserId)
        vm.onNameChange("Ada")
        vm.onEmailChange("work@example.com")

        checkPasswordRetry(vm::onPasswordChange, vm::onCreateClick) { requests.map { it.password } }
    }

    @Test
    fun onRemoveClick_ignoresSecondClickAndAllowsCorrectedRetry() = runTest {
        val requests = mutableListOf<UpdateUserId.UpdateUserIdRequest>()
        coEvery { updateUserId.invoke(capture(requests)) } coAnswers { result.await() }
        val vm = RemoveUserIdViewModel(42L, user.wireForm(), UserIdAction.REMOVE, getPgpKey, updateUserId)

        checkPasswordRetry(vm::onPasswordChange, vm::onRemoveClick) { requests.map { it.password } }
    }

    @Test
    fun onActionClick_ignoresSecondClickAndAllowsCorrectedRetry() = runTest {
        val requests = mutableListOf<ModifySubKey.ModifySubkeyRequest>()
        coEvery { modifySubKey.invoke(capture(requests)) } coAnswers { result.await() }
        val vm = ModifyPgpSubkeyViewModel(42L, "7", SubKeyAction.REMOVE, getPgpKey, modifySubKey)

        checkPasswordRetry(vm::onPasswordChange, vm::onActionClick) { requests.map { it.password } }
    }

    private fun TestScope.checkPasswordRetry(
        changePassword: (String) -> Unit,
        submit: () -> Unit,
        passwords: () -> List<String>,
    ) {
        changePassword("typo")
        runCurrent()
        submit()
        submit()
        runCurrent()
        val pending = passwords()
        result.complete(Outcome.Error("Wrong password", PgpFailure.WrongPassword))
        runCurrent()

        changePassword("corrected")
        runCurrent()
        submit()
        runCurrent()
        assertEquals(listOf("typo"), pending, "Two clicks must submit only one edit while it is pending")
        assertEquals(listOf("typo", "corrected"), passwords(), "A failed edit must allow a corrected retry")
    }

    private fun editForms(): List<Pair<PgpKeyEditViewModel, () -> Unit>> {
        val add = AddUserIdViewModel(42L, getPgpKey, updateUserId)
        add.onNameChange("Ada")
        add.onEmailChange("work@example.com")
        val remove = RemoveUserIdViewModel(42L, user.wireForm(), UserIdAction.REMOVE, getPgpKey, updateUserId)
        val revoke = RemoveUserIdViewModel(42L, user.wireForm(), UserIdAction.REVOKE, getPgpKey, updateUserId)
        val modify = ModifyPgpSubkeyViewModel(42L, "7", SubKeyAction.REVOKE, getPgpKey, modifySubKey)
        return listOf(
            add to add::onCreateClick,
            remove to remove::onRemoveClick,
            revoke to revoke::onRemoveClick,
            modify to modify::onActionClick,
        )
    }

    @Test
    fun editKey_keepsInputAndClearsFailureOnEditBeforeSuccessfulRetry() = runTest {
        for ((vm, submit) in editForms()) {
            val failure = Outcome.Error("Wrong password", PgpFailure.WrongPassword)
            coEvery { updateUserId(any()) } returns failure
            coEvery { modifySubKey(any()) } returns failure
            vm.onPasswordChange("typo")
            runCurrent()
            submit()
            assertTrue(vm.isLoading.value, "An edit must block another submission before dispatch")
            runCurrent()

            assertEquals("Wrong password", vm.errorMessage.value, "A failed edit must explain the failure")
            assertEquals("typo", vm.passwordState.value, "A failed edit must preserve the password")
            if (vm is AddUserIdViewModel) {
                assertEquals("Ada", vm.nameState.value, "A failed add must keep the name")
                assertEquals("work@example.com", vm.emailState.value, "A failed add must keep the email")
            }
            assertNull(vm.navigation.tryReceive().getOrNull(), "Failed edits must leave the form open")
            assertFalse(vm.isLoading.value, "A failed edit must release the button")

            vm.onPasswordChange("corrected")
            runCurrent()
            assertEquals("", vm.errorMessage.value, "Editing the password must clear the failure")
            assertFalse(vm.isError.value, "Editing must clear the error flag")
            coEvery { updateUserId(any()) } returns Outcome.Success(Unit)
            coEvery { modifySubKey(any()) } returns Outcome.Success(Unit)
            submit()
            runCurrent()
            assertEquals(Back, vm.navigation.tryReceive().getOrNull(), "A successful retry must close the form")
            assertFalse(vm.isLoading.value, "A successful edit must release the button")
        }
    }

    @Test
    fun editKey_missingKeyReportsOnLoadAndSubmission() = runTest {
        coEvery { getPgpKey(42L) } returns null
        for ((vm, submit) in editForms()) {
            runCurrent()
            assertEquals("This key could not be found", vm.errorMessage.value, "A missing key must explain the empty form")
            vm.onPasswordChange("passphrase")
            submit()
            runCurrent()
            assertEquals("This key could not be found", vm.errorMessage.value, "An edit requires a loaded key")
            assertFalse(vm.isLoading.value, "A missing key must release the button")
        }
        coVerify(exactly = 0) { updateUserId(any()) }
        coVerify(exactly = 0) { modifySubKey(any()) }
    }

    @Test
    fun editKey_blankFailureIsVisibleUntilResubmission() = runTest {
        val failure = Outcome.Error("  ", PgpFailure.WrongPassword)
        coEvery { updateUserId(any()) } returns failure
        coEvery { modifySubKey(any()) } returns failure
        val forms = editForms()
        runCurrent()
        for ((vm, submit) in forms) {
            submit()
            runCurrent()
            assertTrue(vm.errorMessage.value.isNotBlank(), "A blank failure must have a readable fallback")
        }

        coEvery { updateUserId(any()) } coAnswers { result.await() }
        coEvery { modifySubKey(any()) } coAnswers { result.await() }
        for ((vm, submit) in forms) {
            submit()
            runCurrent()
            assertTrue(vm.isLoading.value, "A retry should reach the use case")
            assertEquals("", vm.errorMessage.value, "Retrying must clear the old failure while waiting")
        }
        result.complete(Outcome.Success(Unit))
        runCurrent()
    }

    @Test
    fun editKey_reportsExceptionsAndReleasesTheButton() = runTest {
        coEvery { updateUserId(any()) } throws IllegalStateException()
        coEvery { modifySubKey(any()) } throws IllegalStateException()
        for ((vm, submit) in editForms()) {
            runCurrent()
            submit()
            runCurrent()
            assertTrue(vm.errorMessage.value.isNotBlank(), "A thrown edit failure needs a readable explanation")
            assertFalse(vm.isLoading.value, "A thrown edit failure must release the button")
            assertNull(vm.navigation.tryReceive().getOrNull(), "A thrown edit failure must keep the form open")
        }
    }

    @Test
    fun editKey_cancellationReleasesTheButtonWithoutReportingFailure() = runTest {
        coEvery { updateUserId(any()) } throws CancellationException()
        coEvery { modifySubKey(any()) } throws CancellationException()
        for ((vm, submit) in editForms()) {
            runCurrent()
            submit()
            runCurrent()
            assertFalse(vm.isLoading.value, "Cancelling an edit must release the button")
            assertFalse(vm.isError.value, "Cancellation must not appear as a failed edit")
        }
    }

    @Test
    fun confirmDelete_ignoresDismissalUntilFailureReleasesTheDialog() = runTest {
        val delete = mockk<DeletePgpKey>()
        coEvery { delete(42L) } coAnswers { result.await() }
        val vm = DeleteKeyViewModel(42L, delete)

        vm.onConfirmDeleteClick()
        vm.onCancelClick()
        runCurrent()
        vm.onCancelClick()
        runCurrent()
        assertNull(vm.navigation.tryReceive().getOrNull(), "Dismissal must not leave a pending deletion")

        result.complete(Outcome.Error("locked", PgpFailure.DeleteKeyPairFailure))
        runCurrent()
        assertEquals("locked", vm.errorMessage.value, "An attempted dismissal must not hide the failure")
        vm.onCancelClick()
        runCurrent()
        assertEquals(Back, vm.navigation.tryReceive().getOrNull(), "The failure dialog must be dismissible")
    }

    @Test
    fun confirmDelete_cancelledBeforeDispatchReleasesTheButton() = runTest {
        val delete = mockk<DeletePgpKey>()
        val vm = DeleteKeyViewModel(42L, delete)
        vm.onConfirmDeleteClick()
        assertTrue(vm.isLoading.value, "The confirmation must be guarded immediately")
        vm.viewModelScope.cancel()
        runCurrent()

        assertFalse(vm.isLoading.value, "Cancellation before dispatch must release the guard")
        coVerify(exactly = 0) { delete(any()) }
    }

    @Test
    fun onConfirmDeleteClick_ignoresSecondClickAndAllowsRetryAfterFailure() = runTest {
        val deletePgpKey = mockk<DeletePgpKey>()
        val ids = mutableListOf<Long>()
        coEvery { deletePgpKey.invoke(capture(ids)) } coAnswers { result.await() }
        val vm = DeleteKeyViewModel(42L, deletePgpKey)

        vm.onConfirmDeleteClick()
        vm.onConfirmDeleteClick()
        runCurrent()
        val pending = ids.toList()
        result.complete(Outcome.Error("locked", PgpFailure.DeleteKeyPairFailure))
        runCurrent()

        vm.onConfirmDeleteClick()
        runCurrent()
        assertEquals(listOf(42L), pending, "A second confirmation must not start a second deletion")
        assertEquals(listOf(42L, 42L), ids, "A failed deletion must allow a retry")
    }
}
