package ai.passman.viewmodel.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.ExecuteReconcileAction
import ai.passman.domain.settings.exception.TransferFailure
import ai.passman.domain.settings.model.ReconcileAction
import ai.passman.viewvo.navigation.Back
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

/**
 * The prompt over a staged inbound vault. Overwrite replaces this device's vault and Merge keeps
 * both sides' rows, so a crossed wire is silent data loss the screen cannot show: each test pins
 * that the tapped button dispatched its own action and neither of the other two.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ReconcileViewModelTest {
    private val executeReconcileAction: ExecuteReconcileAction = mockk(relaxed = true)

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        coEvery { executeReconcileAction.invoke(any()) } returns Outcome.Success(Unit)
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun newVm() = ReconcileViewModel(executeReconcileAction = executeReconcileAction)

    @Test
    fun `merge dispatches Merge and nothing else`() = runTest {
        val vm = newVm()

        vm.onMergeClicked()

        coVerify(exactly = 1) { executeReconcileAction.invoke(ReconcileAction.Merge) }
        coVerify(exactly = 0) { executeReconcileAction.invoke(ReconcileAction.Overwrite) }
        coVerify(exactly = 0) { executeReconcileAction.invoke(ReconcileAction.Delete) }
        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
    }

    @Test
    fun `overwrite dispatches Overwrite and nothing else`() = runTest {
        val vm = newVm()

        vm.onOverwriteClicked()

        coVerify(exactly = 1) { executeReconcileAction.invoke(ReconcileAction.Overwrite) }
        coVerify(exactly = 0) { executeReconcileAction.invoke(ReconcileAction.Merge) }
        coVerify(exactly = 0) { executeReconcileAction.invoke(ReconcileAction.Delete) }
        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
    }

    @Test
    fun `delete dispatches Delete and nothing else`() = runTest {
        val vm = newVm()

        vm.onDeleteClicked()

        coVerify(exactly = 1) { executeReconcileAction.invoke(ReconcileAction.Delete) }
        coVerify(exactly = 0) { executeReconcileAction.invoke(ReconcileAction.Merge) }
        coVerify(exactly = 0) { executeReconcileAction.invoke(ReconcileAction.Overwrite) }
        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
    }

    /** Leaving on a failed reconcile would drop the prompt for a vault still sitting in staging. */
    @Test
    fun `a refused action reports the reason and stays on the screen`() = runTest {
        coEvery { executeReconcileAction.invoke(any()) } returns
            Outcome.Error("the staged vault could not be read", TransferFailure.GeneralTransferFailure)
        val vm = newVm()

        vm.onOverwriteClicked()

        assertEquals("the staged vault could not be read", vm.reconcileError.value)
        assertNull(vm.navigation.tryReceive().getOrNull())
    }

    @Test
    fun `a retry clears the message the previous attempt left`() = runTest {
        coEvery { executeReconcileAction.invoke(any()) } returns
            Outcome.Error("the staged vault could not be read", TransferFailure.GeneralTransferFailure)
        val vm = newVm()
        vm.onMergeClicked()

        coEvery { executeReconcileAction.invoke(any()) } returns Outcome.Success(Unit)
        vm.onMergeClicked()

        assertEquals("", vm.reconcileError.value, "a stale failure over a completed merge reads as a failure")
        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
    }
}
