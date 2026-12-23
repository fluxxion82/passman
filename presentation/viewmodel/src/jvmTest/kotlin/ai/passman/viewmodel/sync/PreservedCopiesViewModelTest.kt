package ai.passman.viewmodel.sync

import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.settings.DeletePreservedCopy
import ai.passman.domain.settings.GetPreservedCopies
import ai.passman.domain.settings.GetPreservedCopyPath
import ai.passman.domain.settings.RestorePreservedCopy
import ai.passman.domain.settings.ShareFile
import ai.passman.domain.settings.model.PreservedCopy
import ai.passman.domain.settings.model.ShareFileKind
import ai.passman.domain.user.VerifyMasterPassword
import ai.passman.domain.user.lock.InMemorySessionLockPersistence
import ai.passman.domain.user.lock.ObserveSessionLock
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext

/**
 * Pins the contract of the screen that reaches displaced key material: nothing happens on a tap,
 * every action is re-read from the repository afterwards, and two confirmations can never be up at
 * once — a user answering one dialog must not be answering a different action than they think.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PreservedCopiesViewModelTest {
    private val getPreservedCopies: GetPreservedCopies = mockk(relaxed = true)
    private val restorePreservedCopy: RestorePreservedCopy = mockk(relaxed = true)
    private val deletePreservedCopy: DeletePreservedCopy = mockk(relaxed = true)
    private val getPreservedCopyPath: GetPreservedCopyPath = mockk(relaxed = true)
    private val shareFile: ShareFile = mockk(relaxed = true)
    private val verifyMasterPassword: VerifyMasterPassword = mockk(relaxed = true)
    private val sessionLock = InMemorySessionLockPersistence()

    private val copy = PreservedCopy(
        artifact = SyncOps.PGP,
        id = "${"a".repeat(32)}-work_secret_ring.asc",
        originalName = "work_secret_ring.asc",
        sizeBytes = 2_048,
        modifiedAt = 1_700_000_000_000,
    )
    private val otherCopy = copy.copy(
        id = "${"b".repeat(32)}-personal_secret_ring.asc",
        originalName = "personal_secret_ring.asc",
    )
    private val verification = CompletableDeferred<Boolean>()
    private lateinit var verificationJob: Job
    private val path = CompletableDeferred<String?>()

    @BeforeTest
    fun setUp() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        coEvery { getPreservedCopies.invoke(Unit) } returns listOf(copy)
    }

    @AfterTest
    fun tearDown() = Dispatchers.resetMain()

    private fun newVm() = PreservedCopiesViewModel(
        getPreservedCopies = getPreservedCopies,
        restorePreservedCopy = restorePreservedCopy,
        deletePreservedCopy = deletePreservedCopy,
        getPreservedCopyPath = getPreservedCopyPath,
        shareFile = shareFile,
        verifyMasterPassword = verifyMasterPassword,
        observeSessionLock = ObserveSessionLock(sessionLock),
    )

    @Test
    fun `lists on open`() = runTest {
        assertEquals(listOf(copy), newVm().copies.value)
    }

    @Test
    fun `a tap stages and changes nothing`() = runTest {
        val viewModel = newVm()

        viewModel.onRestoreClicked(copy)
        viewModel.onDeleteClicked(copy)

        coVerify(exactly = 0) { restorePreservedCopy.invoke(any()) }
        coVerify(exactly = 0) { deletePreservedCopy.invoke(any()) }
    }

    @Test
    fun `restoring reloads, because restore swaps rather than removes`() = runTest {
        coEvery { restorePreservedCopy.invoke(copy) } returns true
        val viewModel = newVm()

        viewModel.onRestoreClicked(copy)
        viewModel.onRestoreConfirmed()

        // Twice: once on open, once after. The restored copy leaves the store and the version it
        // displaced enters it, so the list cannot be patched in place from what the caller knows.
        coVerify(exactly = 2) { getPreservedCopies.invoke(Unit) }
        assertNull(viewModel.pendingRestore.value)
    }

    @Test
    fun `a failed delete says so instead of reporting success`() = runTest {
        coEvery { deletePreservedCopy.invoke(copy) } returns false
        val viewModel = newVm()

        viewModel.onDeleteClicked(copy)
        viewModel.onDeleteConfirmed()

        assertTrue(viewModel.userMessages.tryReceive().getOrNull()?.contains("Couldn't delete") == true)
    }

    @Test
    fun `confirming twice acts once`() = runTest {
        coEvery { deletePreservedCopy.invoke(copy) } returns true
        val viewModel = newVm()

        viewModel.onDeleteClicked(copy)
        viewModel.onDeleteConfirmed()
        viewModel.onDeleteConfirmed()

        coVerify(exactly = 1) { deletePreservedCopy.invoke(copy) }
    }

    @Test
    fun `export asks for the master password before resolving anything`() = runTest {
        val viewModel = newVm()

        viewModel.onExportClicked(copy)

        assertEquals(copy, viewModel.pendingExportPassword.value)
        assertNull(viewModel.pendingShare.value, "nothing is staged until the password is verified")
        // Not even the path: a wrong password must not learn whether the file is still there.
        coVerify(exactly = 0) { getPreservedCopyPath.invoke(any()) }
        coVerify(exactly = 0) { shareFile.invoke(any()) }
    }

    @Test
    fun `a wrong master password exports nothing and keeps the prompt up`() = runTest {
        coEvery { verifyMasterPassword.invoke(any()) } returns false
        val viewModel = newVm()

        viewModel.onExportClicked(copy)
        viewModel.onExportPasswordEntered("not-it")

        assertNotNull(viewModel.exportPasswordError.value)
        assertEquals(copy, viewModel.pendingExportPassword.value, "the prompt stays up to retry")
        assertNull(viewModel.pendingShare.value)
        coVerify(exactly = 0) { getPreservedCopyPath.invoke(any()) }
    }

    @Test
    fun `the right master password stages the kind that claims the least`() = runTest {
        coEvery { verifyMasterPassword.invoke("correct-horse") } returns true
        coEvery { getPreservedCopyPath.invoke(copy) } returns "/tmp/store/${copy.id}"
        val viewModel = newVm()

        viewModel.onExportClicked(copy)
        viewModel.onExportPasswordEntered("correct-horse")

        val staged = assertNotNull(viewModel.pendingShare.value)
        // Not PrivateKey: that wording promises the file is passphrase-protected, and a displaced
        // copy may be a public ring or a whole keystore. Nothing in the store distinguishes them.
        assertEquals(ShareFileKind.DisplacedVersion, staged.kind)
        assertEquals(copy.originalName, staged.displayName)
        assertNull(viewModel.pendingExportPassword.value)
        // Still nothing shared: the password gate is in front of the confirmation, not instead of it.
        coVerify(exactly = 0) { shareFile.invoke(any()) }
    }

    @Test
    fun `export will not raise a prompt over a dialog already open`() = runTest {
        val viewModel = newVm()

        viewModel.onDeleteClicked(copy)
        viewModel.onExportClicked(copy)

        // Otherwise the prompt lands on top of the delete confirmation the user is reading, and the
        // button they press answers a question they were never asked.
        assertNull(viewModel.pendingExportPassword.value)
        assertEquals(copy, viewModel.pendingDelete.value)
    }

    private fun startVerification(password: String = "correct-horse"): PreservedCopiesViewModel {
        coEvery { verifyMasterPassword.invoke(any()) } coAnswers {
            verificationJob = currentCoroutineContext().job
            // Key derivation can return an answer after the prompt has been dismissed.
            withContext(NonCancellable) { verification.await() }
        }
        coEvery { getPreservedCopyPath.invoke(copy) } returns "/tmp/store/${copy.id}"
        val vm = newVm()
        vm.onExportClicked(copy)
        vm.onExportPasswordEntered(password)
        coVerify(exactly = 1) { verifyMasterPassword.invoke(password) }
        return vm
    }

    private fun startPathLookup(): PreservedCopiesViewModel {
        coEvery { getPreservedCopies.invoke(Unit) } returns listOf(copy, otherCopy)
        coEvery { verifyMasterPassword.invoke("correct-horse") } returns true
        coEvery { getPreservedCopyPath.invoke(copy) } coAnswers {
            withContext(NonCancellable) { path.await() }
        }
        coEvery { getPreservedCopyPath.invoke(otherCopy) } returns "/tmp/store/${otherCopy.id}"
        val vm = newVm()
        vm.onExportClicked(copy)
        vm.onExportPasswordEntered("correct-horse")
        coVerify(exactly = 1) { getPreservedCopyPath.invoke(copy) }
        assertEquals(copy, vm.pendingExportPassword.value)
        return vm
    }

    @Test
    fun `dismissing during export verification prevents a late path lookup`() = runTest {
        val vm = startVerification()
        vm.onExportPasswordDismissed()
        assertTrue(verificationJob.isCancelled)
        verification.complete(true)

        assertNull(vm.pendingShare.value)
        assertNull(vm.pendingExportPassword.value)
        coVerify(exactly = 0) { getPreservedCopyPath.invoke(any()) }
    }

    @Test
    fun `the export prompt ignores a second submit and can still dismiss a pending lookup`() = runTest {
        val vm = startPathLookup()
        vm.onExportPasswordEntered("correct-horse")
        coVerify(exactly = 1) { verifyMasterPassword.invoke(any()) }
        coVerify(exactly = 1) { getPreservedCopyPath.invoke(copy) }

        vm.onExportPasswordDismissed()
        path.complete("/tmp/store/${copy.id}")

        assertNull(vm.pendingExportPassword.value)
        assertNull(vm.pendingShare.value)
    }

    @Test
    fun `exporting another copy discards the first path and stages only the second copy`() = runTest {
        val vm = startPathLookup()
        vm.onExportPasswordDismissed()
        vm.onExportClicked(otherCopy)
        path.complete("/tmp/store/${copy.id}")

        assertNull(vm.pendingShare.value)
        assertEquals(otherCopy, vm.pendingExportPassword.value)

        vm.onExportPasswordEntered("correct-horse")
        val staged = assertNotNull(vm.pendingShare.value)
        assertEquals("/tmp/store/${otherCopy.id}", staged.filePath)
        assertEquals(otherCopy.originalName, staged.displayName)
        assertNull(vm.pendingExportPassword.value)
    }

    @Test
    fun `a missing path from a replaced export sends no message`() = runTest {
        val vm = startPathLookup()
        vm.onExportPasswordDismissed()
        vm.onExportClicked(otherCopy)
        path.complete(null)

        assertNull(vm.userMessages.tryReceive().getOrNull())
        assertEquals(otherCopy, vm.pendingExportPassword.value)
        assertNull(vm.pendingShare.value)

        vm.onExportPasswordEntered("correct-horse")
        assertEquals("/tmp/store/${otherCopy.id}", vm.pendingShare.value?.filePath)
        assertNull(vm.pendingExportPassword.value)
    }

    @Test
    fun `a late wrong password leaves the reopened export prompt free of errors`() = runTest {
        val vm = startVerification("wrong")
        vm.onExportPasswordDismissed()
        vm.onExportClicked(copy)
        verification.complete(false)

        assertEquals(copy, vm.pendingExportPassword.value)
        assertNull(vm.exportPasswordError.value)
        assertNull(vm.pendingShare.value)
    }

    @Test
    fun `submitting twice during export verification stages one share`() = runTest {
        val vm = startVerification()
        vm.onExportPasswordEntered("correct-horse")
        verification.complete(true)

        coVerify(exactly = 1) { verifyMasterPassword.invoke(any()) }
        coVerify(exactly = 1) { getPreservedCopyPath.invoke(copy) }
        assertEquals("/tmp/store/${copy.id}", vm.pendingShare.value?.filePath)
        assertNull(vm.pendingExportPassword.value)
    }

    @Test
    fun `a wrong export password can be retried in the same prompt`() = runTest {
        coEvery { verifyMasterPassword.invoke("wrong") } returns false
        coEvery { verifyMasterPassword.invoke("correct-horse") } returns true
        coEvery { getPreservedCopyPath.invoke(copy) } coAnswers { path.await() }
        val vm = newVm()
        vm.onExportClicked(copy)
        vm.onExportPasswordEntered("wrong")
        assertNotNull(vm.exportPasswordError.value)

        vm.onExportPasswordEntered("correct-horse")

        assertNull(vm.exportPasswordError.value)
        assertEquals(copy, vm.pendingExportPassword.value)
        path.complete("/tmp/store/${copy.id}")
        assertNull(vm.pendingExportPassword.value)
        assertEquals("/tmp/store/${copy.id}", vm.pendingShare.value?.filePath)
    }

    @Test
    fun `an idle lock during export verification prevents a late path lookup`() = runTest {
        val vm = startVerification()
        sessionLock.update()
        val promptAfterLock = vm.pendingExportPassword.value
        verification.complete(true)

        assertNull(vm.pendingShare.value)
        assertNull(promptAfterLock)
        coVerify(exactly = 0) { getPreservedCopyPath.invoke(any()) }
    }

    @Test
    fun `an idle lock discards an export path lookup in progress`() = runTest {
        val vm = startPathLookup()
        sessionLock.update()
        path.complete("/tmp/store/${copy.id}")

        assertNull(vm.pendingShare.value)
        assertNull(vm.pendingExportPassword.value)
    }

    @Test
    fun `an idle lock clears a staged share and closes the export prompt`() = runTest {
        val vm = startPathLookup()
        path.complete("/tmp/store/${copy.id}")
        assertNotNull(vm.pendingShare.value)

        sessionLock.update()

        assertNull(vm.pendingShare.value)
        assertNull(vm.pendingExportPassword.value)
    }
}
