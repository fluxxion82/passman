package ai.passman.viewmodel.pgp

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.DeletePgpKey
import ai.passman.domain.pgp.GetAllPgpKeys
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.viewmodel.pgp.keys.DeleteKeyViewModel
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class PgpDeletionMessageTest {
    private val getAllKeys = mockk<GetAllPgpKeys>()
    private val deletePgpKey = mockk<DeletePgpKey>()

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        coEvery { getAllKeys.invoke(Unit) } returns emptyFlow()
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun deleteSelection(vararg ids: Long): String {
        val vm = PgpHomeViewModel(
            getAllKeys = getAllKeys,
            syncPgpKeys = mockk(),
            getSyncTargets = mockk(),
            updateTrustedDeviceHost = mockk(),
            deletePgpKey = deletePgpKey,
            importDeveloperKey = mockk(),
        )
        vm.selectedIds.value = ids.toSet()
        vm.deleteSelected()
        return assertNotNull(vm.userMessages.tryReceive().getOrNull(), "deletion must report its result")
    }

    @Test
    fun deleteSelected_showsTheReasonForOneFailedKey() = runTest {
        val reason = "shared.asc is shared with other keys."
        coEvery { deletePgpKey(1L) } returns Outcome.Error(reason, PgpFailure.DeleteKeyPairFailure)

        assertEquals(reason, deleteSelection(1L), "the single-key message must explain the refusal")
    }

    @Test
    fun deleteSelected_keepsTheCountsAndFirstReasonEvenWhenALaterDeletionIsPartial() = runTest {
        val reason = "Could not read key file unreadable.asc."
        coEvery { deletePgpKey(1L) } returns Outcome.Success(Unit)
        coEvery { deletePgpKey(2L) } returns Outcome.Error(reason, PgpFailure.DeleteKeyPairFailure)
        coEvery { deletePgpKey(3L) } returns Outcome.Error("public.asc remains", PgpFailure.PartialKeyDeletion)

        val message = deleteSelection(1L, 2L, 3L)

        assertTrue("Deleted 1 of 3 PGP keys; 2 failed" in message, "only complete deletions count as successes")
        assertTrue(reason in message, "the summary must include the first failure reason")
        assertTrue("partial" in message, "the summary must flag a partial deletion even after another failure")
    }

    @Test
    fun confirmDelete_showsAnErrorEvenWhenTheReasonIsBlank() = runTest {
        coEvery { deletePgpKey(1L) } returns Outcome.Error("", PgpFailure.DeleteKeyPairFailure)
        val vm = DeleteKeyViewModel(1L, deletePgpKey)

        vm.onConfirmDeleteClick()

        assertTrue(vm.isError.value, "a failed deletion must replace the confirmation with the error dialog")
        assertTrue(vm.errorMessage.value.isNotBlank(), "the error dialog must include a readable fallback")
    }
}
