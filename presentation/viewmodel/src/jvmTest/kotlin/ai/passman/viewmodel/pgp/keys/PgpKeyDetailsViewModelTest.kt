package ai.passman.viewmodel.pgp.keys

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.CreatePublicKeyFile
import ai.passman.domain.pgp.ExportPgpPrivateKey
import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.GetPgpPublicKeyPath
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.domain.pgp.model.PgpPrivateKeyExport
import ai.passman.domain.pgp.model.SubKeyAction
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.pgp.model.UserIdAction
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.domain.settings.ShareFile
import ai.passman.domain.settings.model.ShareFileKind
import ai.passman.viewvo.navigation.KeyDeleted
import ai.passman.viewvo.navigation.ModifySubKey
import ai.passman.viewvo.navigation.RemoveUserId
import ai.passman.viewvo.navigation.RevokeUserId
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.viewModelScope
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

/**
 * Pins the share/export contract: nothing leaves the app without the user confirming a staged
 * request, share failures surface as user messages instead of silence, and private-key export is
 * gated behind a passphrase the domain layer verifies.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PgpKeyDetailsViewModelTest {
    private val getPgpKey: GetPgpKey = mockk(relaxed = true)
    private val getPgpPublicKeyPath: GetPgpPublicKeyPath = mockk(relaxed = true)
    private val createPublicKeyFile: CreatePublicKeyFile = mockk()
    private val exportPgpPrivateKey: ExportPgpPrivateKey = mockk(relaxed = true)
    private val shareFile: ShareFile = mockk(relaxed = true)
    private val pgpEventPersistence: PgpEventPersistence = mockk()

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        coEvery { getPgpKey.invoke(any()) } returns keyPair()
        every { pgpEventPersistence.events() } returns MutableSharedFlow()
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun newVm() = PgpKeyDetailsViewModel(
        keyId = 42L,
        getPgpKey = getPgpKey,
        getPgpPublicKeyPath = getPgpPublicKeyPath,
        createPublicKeyFile = createPublicKeyFile,
        exportPgpPrivateKey = exportPgpPrivateKey,
        shareFile = shareFile,
        pgpEventPersistence = pgpEventPersistence,
    )

    private fun keyPair(): PgpKeyPair {
        val publicKey = PgpKey(
            fileName = "ada_public_ring.asc",
            path = "/keys/ada_public_ring.asc",
            type = PgpKeyType.Public,
            keyId = 42L,
            creationTime = 0L,
            expirationTime = null,
            isRevoked = false,
            algorithm = "RSA",
            bitStrength = 4096,
            userIds = listOf(UserId(name = "Ada", email = "ada@example.com", isRevoked = false)),
            fingerprint = "ABCD",
            isMaster = true,
            isSigningKey = true,
            isEncryptionKey = true,
        )
        return PgpKeyPair(
            publicKey = publicKey,
            secretKey = publicKey.copy(
                fileName = "ada_secret_ring.asc",
                path = "/keys/ada_secret_ring.asc",
                type = PgpKeyType.Secret,
            ),
        )
    }

    @Test
    fun onDeleteKeyClick_refreshesUserIdsAfterCancelledDeletion() = runTest {
        val events = MutableSharedFlow<PgpEvent>()
        every { pgpEventPersistence.events() } returns events
        val vm = newVm()
        val original = keyPair()
        assertEquals(original, vm.pgpKey.value, "Details should start with the original key")

        vm.onDeleteKeyClick()
        assertEquals(KeyDeleted(42L), vm.navigation.tryReceive().getOrNull(), "Delete should open confirmation")

        // Dismissing confirmation leaves the key in place and sends no deletion event.
        val added = UserId("Ada", "work@example.com", isRevoked = false)
        val updated = original.copy(publicKey = original.publicKey.copy(userIds = original.publicKey.userIds + added))
        coEvery { getPgpKey.invoke(42L) } returns updated
        events.emit(PgpEvent.UserIdModification)

        assertEquals(updated, vm.pgpKey.value, "Cancelling deletion must keep details listening for added user IDs")
    }

    @Test
    fun onKeyDeleted_clearsDetailsAndDiscardsPendingActions() = runTest {
        val events = MutableSharedFlow<PgpEvent>()
        every { pgpEventPersistence.events() } returns events
        coEvery { getPgpPublicKeyPath(42L) } returns Outcome.Success("/keys/public.asc")
        val vm = newVm()
        vm.onShareKeyClick()
        vm.onExportPrivateKeyClick()
        assertNotNull(vm.pendingShare.value, "Sharing should be staged before deletion")
        assertTrue(vm.exportPassphraseRequested.value, "Export should be offered before deletion")

        coEvery { getPgpKey(42L) } returns null
        events.emit(PgpEvent.KeyModified)

        assertNull(vm.pgpKey.value, "A deleted key must disappear from details")
        assertTrue(vm.keyUnavailable.value, "The open screen must report that the key is unavailable")
        assertNull(vm.pendingShare.value, "A deleted key must no longer be offered for sharing")
        assertEquals(false, vm.exportPassphraseRequested.value, "Deletion must close the export prompt")
        vm.onShareConfirmed()
        vm.onShareKeyClick()
        vm.onExportPrivateKeyClick()
        vm.onExportPassphraseEntered("password")
        vm.onAddUserId()
        val displayed = keyPair().publicKey
        vm.onRemoveUserId(displayed, displayed.userIds.first())
        vm.onRemoveSubKey(displayed, displayed.copy(keyId = 7L, isMaster = false))
        assertNull(vm.navigation.tryReceive().getOrNull(), "Stale edit clicks must not open a form")
        assertEquals(false, vm.exportPassphraseRequested.value, "A stale click must not reopen export")
        coVerify(exactly = 1) { getPgpPublicKeyPath(42L) }
        coVerify(exactly = 0) { shareFile(any()) }
        coVerify(exactly = 0) { exportPgpPrivateKey(any()) }

        coEvery { getPgpKey(42L) } returns keyPair()
        events.emit(PgpEvent.KeyCreated)
        assertEquals(keyPair(), vm.pgpKey.value, "A restored key should be available again")
        assertEquals(false, vm.keyUnavailable.value, "Restoration must remove the unavailable state")
    }

    @Test
    fun userIdActions_ignoreReorderedRowsUntilReselected() = runTest {
        val events = MutableSharedFlow<PgpEvent>()
        every { pgpEventPersistence.events() } returns events
        val key = keyPair()
        val first = key.publicKey.userIds.single()
        val second = UserId("Ada", "work@example.com", isRevoked = false, raw = "Ada  <work@example.com>")
        val displayed = key.publicKey.copy(userIds = listOf(first, second))
        val reordered = displayed.copy(userIds = listOf(second, first))
        coEvery { getPgpKey(42L) } returns key.copy(publicKey = displayed) andThen key.copy(publicKey = reordered)
        val vm = newVm()

        events.emit(PgpEvent.UserIdModification)
        vm.onRemoveUserId(displayed, second)
        vm.onRevokeUserId(displayed, second)
        assertNull(vm.navigation.tryReceive().getOrNull(), "Reordering user IDs must invalidate old remove and revoke actions")

        vm.onRemoveUserId(reordered, second)
        assertEquals(
            RemoveUserId(42L, second.wireForm(), UserIdAction.REMOVE), vm.navigation.tryReceive().getOrNull(),
            "Removing a newly selected identity must use its exact wire form",
        )
        vm.onRevokeUserId(reordered, first)
        assertEquals(
            RevokeUserId(42L, first.wireForm(), UserIdAction.REVOKE), vm.navigation.tryReceive().getOrNull(),
            "Revoking a newly selected identity must target that entry",
        )
    }

    @Test
    fun userIdActions_stillWorkForAUserIdListedTwice() = runTest {
        val key = keyPair()
        val repeated = UserId("Ada", "ada@example.com", isRevoked = false, raw = "Ada <ada@example.com>")
        val displayed = key.publicKey.copy(userIds = listOf(repeated, repeated))
        coEvery { getPgpKey(42L) } returns key.copy(publicKey = displayed)
        val vm = newVm()

        vm.onRemoveUserId(displayed, repeated)

        assertEquals(
            RemoveUserId(42L, repeated.wireForm(), UserIdAction.REMOVE), vm.navigation.tryReceive().getOrNull(),
            "The edit goes by the user ID text, so a repeated entry must stay removable",
        )
    }

    @Test
    fun subKeyActions_ignoreRemovedRowEvenWhenAnotherSubkeyTakesItsPlace() = runTest {
        val events = MutableSharedFlow<PgpEvent>()
        every { pgpEventPersistence.events() } returns events
        val key = keyPair()
        val first = key.publicKey.copy(keyId = 7L, fingerprint = "FIRST", isMaster = false)
        val second = first.copy(keyId = 8L, fingerprint = "SECOND")
        val displayed = key.publicKey.copy(subKeys = listOf(first, second))
        val shortened = displayed.copy(subKeys = listOf(second))
        coEvery { getPgpKey(42L) } returns key.copy(publicKey = displayed) andThen key.copy(publicKey = shortened)
        val vm = newVm()

        events.emit(PgpEvent.KeyModified)
        vm.onRemoveSubKey(displayed, first)
        vm.onRevokeSubKey(displayed, first)
        assertNull(vm.navigation.tryReceive().getOrNull(), "A shortened list must not redirect actions to the next subkey")

        vm.onRemoveSubKey(shortened, second)
        assertEquals(
            ModifySubKey(42L, "8", SubKeyAction.REMOVE), vm.navigation.tryReceive().getOrNull(),
            "Removal must target the reselected subkey",
        )
        vm.onRevokeSubKey(shortened, second)
        assertEquals(
            ModifySubKey(42L, "8", SubKeyAction.REVOKE), vm.navigation.tryReceive().getOrNull(),
            "Revocation must target the reselected subkey",
        )
    }

    @Test
    fun refreshKey_readFailureKeepsTheLastKeyAndReportsIt() = runTest {
        val events = MutableSharedFlow<PgpEvent>()
        every { pgpEventPersistence.events() } returns events
        val vm = newVm()
        coEvery { getPgpKey(42L) } throws IllegalStateException()

        events.emit(PgpEvent.KeyModified)

        assertEquals(keyPair(), vm.pgpKey.value, "A failed read must keep the last known key")
        assertEquals(false, vm.keyUnavailable.value, "A failed read does not establish deletion")
        assertEquals("Could not load this key", vm.userMessages.tryReceive().getOrNull(), "A failed refresh must be reported")
    }

    @Test
    fun exportPrivateKey_completionAfterDeletionDoesNotOfferSharing() = runTest {
        val events = MutableSharedFlow<PgpEvent>()
        every { pgpEventPersistence.events() } returns events
        val export = CompletableDeferred<Outcome<PgpPrivateKeyExport>>()
        coEvery { exportPgpPrivateKey(any()) } coAnswers { export.await() }
        val vm = newVm()
        vm.onExportPrivateKeyClick()
        vm.onExportPassphraseEntered("password")
        coEvery { getPgpKey(42L) } returns null
        events.emit(PgpEvent.KeyModified)
        export.complete(Outcome.Success(PgpPrivateKeyExport("/keys/export.asc")))

        coVerify(exactly = 1) { exportPgpPrivateKey(any()) }
        assertNull(vm.pendingShare.value, "A late export must not reopen sharing for a deleted key")
        verify(exactly = 1) { exportPgpPrivateKey.discard("/keys/export.asc") }
    }

    @Test
    fun exportPrivateKey_stagesUnreadableFileNamesOnlyForThatConfirmation() = runTest {
        val files = listOf("damaged.asc", "partial.gpg")
        coEvery { exportPgpPrivateKey(any()) } returns Outcome.Success(PgpPrivateKeyExport("/copy.asc", files))
        val vm = newVm()
        vm.onExportPassphraseEntered("password")

        val pending = assertNotNull(vm.pendingShare.value)
        assertEquals("/copy.asc", pending.request.filePath)
        assertEquals(files, pending.unreadableFiles)
        vm.onShareDismissed()
        coEvery { getPgpPublicKeyPath(42L) } returns Outcome.Success("/public.asc")
        vm.onShareKeyClick()
        assertTrue(assertNotNull(vm.pendingShare.value).unreadableFiles.isEmpty())
    }

    @Test
    fun clearingTheViewModel_discardsAPendingPrivateExport() = runTest {
        coEvery { exportPgpPrivateKey(any()) } returns Outcome.Success(PgpPrivateKeyExport("/private.asc"))
        val vm = newVm()
        vm.onExportPassphraseEntered("password")
        assertNotNull(vm.pendingShare.value)

        ViewModelStore().apply { put("details", vm) }.clear()

        assertNull(vm.pendingShare.value)
        verify(exactly = 1) { exportPgpPrivateKey.discard("/private.asc") }
    }

    @Test
    fun clearingTheViewModel_leavesAPendingPublicFileAlone() = runTest {
        coEvery { getPgpPublicKeyPath(42L) } returns Outcome.Success("/public.asc")
        val vm = newVm()
        vm.onShareKeyClick()
        assertNotNull(vm.pendingShare.value)

        ViewModelStore().apply { put("details", vm) }.clear()

        assertNull(vm.pendingShare.value)
        verify(exactly = 0) { exportPgpPrivateKey.discard(any()) }
    }

    @Test
    fun exportPrivateKey_dismissalDiscardsPendingAndLateResults() = runTest {
        coEvery { exportPgpPrivateKey(any()) } returns Outcome.Success(PgpPrivateKeyExport("/first.asc"))
        val vm = newVm()
        vm.onExportPassphraseEntered("password")
        vm.onShareDismissed()
        verify(exactly = 1) { exportPgpPrivateKey.discard("/first.asc") }

        val export = CompletableDeferred<Outcome<PgpPrivateKeyExport>>()
        coEvery { exportPgpPrivateKey(any()) } coAnswers { export.await() }
        vm.onExportPassphraseEntered("password")
        vm.onShareDismissed()
        export.complete(Outcome.Success(PgpPrivateKeyExport("/late.asc")))
        assertNull(vm.pendingShare.value)
        verify(exactly = 1) { exportPgpPrivateKey.discard("/late.asc") }
    }

    @Test
    fun exportPrivateKey_discardsAFailedShareButLeavesAnOfferedFileForTheReceiver() = runTest {
        val vm = newVm()
        coEvery { exportPgpPrivateKey(any()) } returns Outcome.Success(PgpPrivateKeyExport("/failed.asc"))
        coEvery { shareFile(any()) } returns false
        vm.onExportPassphraseEntered("password")
        vm.onShareConfirmed()
        verify(exactly = 1) { exportPgpPrivateKey.discard("/failed.asc") }
        assertNotNull(vm.userMessages.tryReceive().getOrNull())

        coEvery { exportPgpPrivateKey(any()) } returns Outcome.Success(PgpPrivateKeyExport("/offered.asc"))
        coEvery { shareFile(any()) } returns true
        vm.onExportPassphraseEntered("password")
        vm.onShareConfirmed()
        vm.onShareDismissed()
        verify(exactly = 0) { exportPgpPrivateKey.discard("/offered.asc") }
    }

    @Test
    fun exportPrivateKey_discardsAPendingResultWhenTheKeyDisappears() = runTest {
        val events = MutableSharedFlow<PgpEvent>()
        every { pgpEventPersistence.events() } returns events
        coEvery { exportPgpPrivateKey(any()) } returns Outcome.Success(PgpPrivateKeyExport("/pending.asc"))
        val vm = newVm()
        vm.onExportPassphraseEntered("password")
        coEvery { getPgpKey(42L) } returns null
        events.emit(PgpEvent.KeyModified)

        assertNull(vm.pendingShare.value)
        verify(exactly = 1) { exportPgpPrivateKey.discard("/pending.asc") }
    }

    @Test
    fun onCreatePublicKeyFile_cancellationBeforeDispatchReleasesLoading() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        coEvery { getPgpKey(42L) } returns keyPair().copy(hasPublicKeyFile = false)
        val vm = newVm()
        runCurrent()

        vm.onCreatePublicKeyFile()
        assertTrue(vm.creatingPublicKeyFile.value, "Public file creation must be guarded before dispatch")
        vm.viewModelScope.cancel()
        runCurrent()

        assertFalse(vm.creatingPublicKeyFile.value, "Cancellation before dispatch must release the public file button")
        assertNull(vm.userMessages.tryReceive().getOrNull(), "Cancellation must not report a write failure")
        coVerify(exactly = 0) { createPublicKeyFile(any()) }
    }

    @Test
    fun onCreatePublicKeyFile_exceptionReportsFailureAndAllowsRetry() = runTest {
        coEvery { getPgpKey(42L) } returns keyPair().copy(hasPublicKeyFile = false)
        coEvery { createPublicKeyFile(42L) } throws IllegalStateException() andThen Outcome.Success(Unit)
        val vm = newVm()

        vm.onCreatePublicKeyFile()
        assertEquals(
            "Could not create the public key file.", vm.userMessages.tryReceive().getOrNull(),
            "A thrown write failure must reach the user",
        )
        assertFalse(vm.creatingPublicKeyFile.value, "A thrown write failure must release the public file button")

        vm.onCreatePublicKeyFile()
        assertEquals(
            "Public key file created.", vm.userMessages.tryReceive().getOrNull(),
            "A successful retry must report the created file",
        )
        assertFalse(vm.creatingPublicKeyFile.value, "A successful write must release the public file button")
    }

    @Test
    fun `two taps create one public file and a failure is reported`() = runTest {
        coEvery { getPgpKey.invoke(42L) } returns keyPair().copy(hasPublicKeyFile = false)
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { createPublicKeyFile.invoke(42L) } coAnswers { result.await() }
        val vm = newVm()

        vm.onCreatePublicKeyFile()
        vm.onCreatePublicKeyFile()
        result.complete(Outcome.Error("Disk full", PgpFailure.GeneralPgpError("Disk full")))

        coVerify(exactly = 1) { createPublicKeyFile.invoke(42L) }
        assertEquals("Disk full", vm.userMessages.tryReceive().getOrNull(), "the failure must reach the user")
    }

    @Test
    fun `share click stages a public-key-only request and nothing leaves before confirmation`() = runTest {
        coEvery { getPgpPublicKeyPath.invoke(42L) } returns Outcome.Success("/keys/ada_public_ring.asc")
        val vm = newVm()

        vm.onShareKeyClick()

        val staged = assertNotNull(vm.pendingShare.value).request
        assertEquals("/keys/ada_public_ring.asc", staged.filePath)
        assertEquals(ShareFileKind.PublicKeyOnly, staged.kind)
        coVerify(exactly = 0) { shareFile.invoke(any()) }

        vm.onShareConfirmed()

        coVerify(exactly = 1) { shareFile.invoke(staged) }
        assertNull(vm.pendingShare.value)
    }

    @Test
    fun `a failed public key path lookup surfaces a user message instead of silence`() = runTest {
        coEvery { getPgpPublicKeyPath.invoke(42L) } returns
            Outcome.Error("no public key ring file for key", PgpFailure.SharePublicKeyFailure)
        val vm = newVm()

        vm.onShareKeyClick()

        assertNotNull(vm.userMessages.tryReceive().getOrNull())
        assertNull(vm.pendingShare.value)
        coVerify(exactly = 0) { shareFile.invoke(any()) }
    }

    @Test
    fun `export asks for the passphrase and stages a private-key share once the unlock succeeds`() = runTest {
        coEvery { exportPgpPrivateKey.invoke(ExportPgpPrivateKey.Request(42L, "hunter2")) } returns
            Outcome.Success(PgpPrivateKeyExport("/secret-keys/private-key-000000000000002A.asc"))
        val vm = newVm()

        vm.onExportPrivateKeyClick()
        assertEquals(true, vm.exportPassphraseRequested.value)

        vm.onExportPassphraseEntered("hunter2")

        assertEquals(false, vm.exportPassphraseRequested.value)
        val staged = assertNotNull(vm.pendingShare.value).request
        assertEquals("/secret-keys/private-key-000000000000002A.asc", staged.filePath)
        assertEquals(ShareFileKind.PrivateKey, staged.kind)
        coVerify(exactly = 0) { shareFile.invoke(any()) }
    }

    @Test
    fun `a wrong export passphrase keeps the names of unchecked files`() = runTest {
        val warning = "Could not fully check alice.asc, newer.gpg."
        coEvery { exportPgpPrivateKey.invoke(any()) } returns
            Outcome.Error("the passphrase did not unlock this key. $warning", PgpFailure.WrongPassword)
        val vm = newVm()
        vm.onExportPrivateKeyClick()
        vm.onExportPassphraseEntered("wrong")

        assertEquals(
            "That passphrase did not unlock this key — private key not exported. $warning",
            vm.userMessages.tryReceive().getOrNull(),
        )
        assertNull(vm.pendingShare.value)
        coVerify(exactly = 0) { shareFile.invoke(any()) }
    }

    @Test
    fun `a wrong export passphrase surfaces a message and stages nothing`() = runTest {
        coEvery { exportPgpPrivateKey.invoke(any()) } returns
            Outcome.Error("the passphrase did not unlock this key", PgpFailure.WrongPassword)
        val vm = newVm()

        vm.onExportPrivateKeyClick()
        vm.onExportPassphraseEntered("wrong")

        val message = assertNotNull(vm.userMessages.tryReceive().getOrNull())
        assertTrue(message.contains("did not unlock this key"), "got: $message")
        assertNull(vm.pendingShare.value)
        coVerify(exactly = 0) { shareFile.invoke(any()) }
    }

    @Test
    fun `dismissing the confirmation drops the pending share`() = runTest {
        coEvery { getPgpPublicKeyPath.invoke(42L) } returns Outcome.Success("/keys/ada_public_ring.asc")
        val vm = newVm()
        vm.onShareKeyClick()

        vm.onShareDismissed()

        assertNull(vm.pendingShare.value)
        coVerify(exactly = 0) { shareFile.invoke(any()) }
    }
}
