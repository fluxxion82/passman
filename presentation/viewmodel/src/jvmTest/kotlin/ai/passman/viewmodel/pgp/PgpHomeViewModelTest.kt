package ai.passman.viewmodel.pgp

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.GetSyncTargets
import ai.passman.domain.connectivity.UpdateTrustedDeviceHost
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.pgp.DeletePgpKey
import ai.passman.domain.pgp.GetAllPgpKeys
import ai.passman.domain.pgp.ImportDeveloperKey
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.settings.SyncPgpKeys
import ai.passman.domain.settings.model.SyncSessionState
import ai.passman.viewmodel.sync.SyncTargetPickerState
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

/**
 * The PGP screen's own sync surface: the session runs against the record the user tapped, and a
 * restart releases its predecessor rather than leaving port 2323 bound with nothing serving it.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PgpHomeViewModelTest {
    private val getAllKeys: GetAllPgpKeys = mockk(relaxed = true)
    private val syncPgpKeys: SyncPgpKeys = mockk(relaxed = true)
    private val getSyncTargets: GetSyncTargets = mockk(relaxed = true)
    private val updateTrustedDeviceHost: UpdateTrustedDeviceHost = mockk(relaxed = true)
    private val deletePgpKey: DeletePgpKey = mockk(relaxed = true)
    private val importDeveloperKey: ImportDeveloperKey = mockk(relaxed = true)

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        coEvery { getAllKeys.invoke(Unit) } returns emptyFlow()
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun newVm() = PgpHomeViewModel(
        getAllKeys = getAllKeys,
        syncPgpKeys = syncPgpKeys,
        getSyncTargets = getSyncTargets,
        updateTrustedDeviceHost = updateTrustedDeviceHost,
        deletePgpKey = deletePgpKey,
        importDeveloperKey = importDeveloperKey,
    )

    private fun device(name: String, host: String = "10.0.0.1") = TrustedDevice(
        name = name, fingerprint = "fp-$name", lastHost = host,
    )

    // ------------------------------------------------------------------ target selection

    @Test
    fun `sync with no trusted devices prompts to pair instead of starting`() = runTest {
        coEvery { getSyncTargets.invoke(Unit) } returns emptyList()
        val vm = newVm()

        vm.onSyncClick()

        assertEquals(SyncTargetPickerState.NoDevices, vm.syncTargetPicker.state.value)
        verify(exactly = 0) { syncPgpKeys.invoke(any()) }
    }

    @Test
    fun `sync with one trusted device starts immediately against that device`() = runTest {
        val only = device("desk", host = "10.0.0.7")
        coEvery { getSyncTargets.invoke(Unit) } returns listOf(only)
        every { syncPgpKeys.invoke(only) } returns emptyFlow()
        val vm = newVm()

        vm.onSyncClick()

        verify(exactly = 1) { syncPgpKeys.invoke(only) }
        assertEquals(SyncTargetPickerState.Hidden, vm.syncTargetPicker.state.value)
    }

    @Test
    fun `sync with two trusted devices opens the chooser and starts nothing`() = runTest {
        val targets = listOf(device("desk"), device("phone"))
        coEvery { getSyncTargets.invoke(Unit) } returns targets
        val vm = newVm()

        vm.onSyncClick()

        assertEquals(SyncTargetPickerState.Choosing(targets), vm.syncTargetPicker.state.value)
        verify(exactly = 0) { syncPgpKeys.invoke(any()) }
    }

    /** Two pairings can share a host, so the session has to run against the row that was tapped. */
    @Test
    fun `the tapped device reaches the session even when another pairing shares its host`() = runTest {
        val first = device("desk", host = "10.0.0.9")
        val tapped = device("desk-re-paired", host = "10.0.0.9")
        coEvery { getSyncTargets.invoke(Unit) } returns listOf(first, tapped)
        every { syncPgpKeys.invoke(tapped) } returns emptyFlow()
        val vm = newVm()

        vm.onSyncClick()
        vm.onSyncTargetChosen(tapped)

        verify(exactly = 1) { syncPgpKeys.invoke(tapped) }
        verify(exactly = 0) { syncPgpKeys.invoke(first) }
        assertEquals(SyncTargetPickerState.Hidden, vm.syncTargetPicker.state.value)
    }

    // ------------------------------------------------------------------ session lifecycle

    @Test
    fun `the session's states reach the banner`() = runTest {
        val only = device("desk", host = "10.0.0.7")
        coEvery { getSyncTargets.invoke(Unit) } returns listOf(only)
        every { syncPgpKeys.invoke(only) } returns flow {
            emit(SyncSessionState.AwaitingPeer("10.0.0.7", 60))
            emit(SyncSessionState.Success("10.0.0.7"))
        }
        val vm = newVm()

        vm.onSyncClick()
        runCurrent()

        assertEquals(SyncSessionState.Success("10.0.0.7"), vm.syncSessionState.value)
        vm.acknowledgeSyncState()
        assertEquals(SyncSessionState.Idle, vm.syncSessionState.value)
    }

    @Test
    fun `tapping sync while a session is visible cancels it instead of starting a second`() = runTest {
        val only = device("desk", host = "10.0.0.7")
        coEvery { getSyncTargets.invoke(Unit) } returns listOf(only)
        every { syncPgpKeys.invoke(only) } returns flow {
            emit(SyncSessionState.AwaitingPeer("10.0.0.7", 60))
            awaitCancellation()
        }
        val vm = newVm()
        vm.onSyncClick()
        runCurrent()
        assertEquals(SyncSessionState.AwaitingPeer("10.0.0.7", 60), vm.syncSessionState.value)

        vm.onSyncClick()
        runCurrent()

        assertEquals(SyncSessionState.Idle, vm.syncSessionState.value)
        verify(exactly = 1) { syncPgpKeys.invoke(only) }
    }

    /**
     * #12/#37. The `cancelAndJoin` half is deliberately not asserted: a test dispatcher queues the
     * cancelled coroutine's resumption ahead of the new launch, so plain `cancel()` orders the
     * same. Only a real dispatcher separates them, which leaves that on the device gate.
     */
    @Test
    fun `choosing a new target releases the session already running`() = runTest {
        val order = mutableListOf<String>()
        val first = device("desk", host = "10.0.0.7")
        val second = device("phone", host = "10.0.0.8")
        every { syncPgpKeys.invoke(first) } returns flow {
            emit(SyncSessionState.AwaitingPeer("10.0.0.7", 60))
            try {
                awaitCancellation()
            } finally {
                order += "first released"
            }
        }
        every { syncPgpKeys.invoke(second) } returns flow {
            order += "second started"
            emit(SyncSessionState.Syncing("10.0.0.8"))
        }
        val vm = newVm()

        vm.onSyncTargetChosen(first)
        runCurrent()
        vm.onSyncTargetChosen(second)
        runCurrent()

        assertEquals(listOf("first released", "second started"), order)
    }

    // ------------------------------------------------------------------ selection and messages

    @Test
    fun `a duplicate numeric id prevents navigation and clears selection on refresh`() = runTest {
        val first = keyPair(1L)
        val second = first.copy(publicKey = first.publicKey.copy(fingerprint = "OTHER"))
        val updates = MutableStateFlow(listOf(first))
        coEvery { getAllKeys.invoke(Unit) } returns updates
        val vm = newVm()
        vm.onKeyLongPress(first)
        assertEquals(setOf(1L), vm.selectedIds.value)

        updates.value = listOf(first, second)
        assertEquals(emptySet(), vm.selectedIds.value)
        vm.onKeyLongPress(first)
        assertEquals(emptySet(), vm.selectedIds.value)
        vm.onKeyClicked(second)
        assertEquals(null, vm.navigation.tryReceive().getOrNull())
    }

    @Test
    fun deleteSelected_ignoresSecondClickAndAllowsRetryAfterFailure() = runTest {
        val key = keyPair(1L)
        coEvery { getAllKeys.invoke(Unit) } returns flowOf(listOf(key))
        val result = CompletableDeferred<Outcome<Unit>>()
        val ids = mutableListOf<Long>()
        coEvery { deletePgpKey.invoke(capture(ids)) } coAnswers { result.await() }
        val vm = newVm()
        vm.toggleSelect(key)

        vm.deleteSelected()
        vm.deleteSelected()
        runCurrent()
        val pending = ids.toList()
        result.complete(Outcome.Error("locked", PgpFailure.DeleteKeyPairFailure))
        runCurrent()

        if (vm.selectedIds.value.isEmpty()) vm.toggleSelect(key)
        vm.deleteSelected()
        runCurrent()
        assertEquals(listOf(1L), pending, "A second click must not delete the same selection twice")
        assertEquals(listOf(1L, 1L), ids, "A failed selection deletion must allow a retry")
    }

    @Test
    fun deleteSelected_preservesKeysSelectedWhileDeletionIsPending() = runTest {
        val first = keyPair(1L)
        val second = keyPair(2L)
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { getAllKeys.invoke(Unit) } returns flowOf(listOf(first, second))
        coEvery { deletePgpKey(1L) } coAnswers { result.await() }
        val vm = newVm()
        vm.toggleSelect(first)
        vm.deleteSelected()
        vm.toggleSelect(second)
        assertEquals(true, vm.isDeleting.value, "Delete must stay disabled until the submitted batch completes")
        assertEquals(setOf(1L, 2L), vm.selectedIds.value, "Another key can be selected during deletion")

        result.complete(Outcome.Success(Unit))
        runCurrent()

        assertEquals(setOf(2L), vm.selectedIds.value, "Only the submitted selection should be removed")
        assertEquals(false, vm.isDeleting.value, "Delete must become available for the new selection")
    }

    @Test
    fun deleteSelected_cancellationKeepsSelectionAndAllowsRetry() = runTest {
        val key = keyPair(1L)
        coEvery { getAllKeys.invoke(Unit) } returns flowOf(listOf(key))
        coEvery { deletePgpKey(1L) } throws CancellationException()
        val vm = newVm()
        vm.toggleSelect(key)
        vm.deleteSelected()
        runCurrent()

        assertEquals(false, vm.isDeleting.value, "A cancelled deletion must release the selection guard")
        assertEquals(setOf(1L), vm.selectedIds.value, "Cancellation must keep the selection available for retry")
        assertEquals(null, vm.userMessages.tryReceive().getOrNull(), "Cancellation must not report a failed deletion")
        coEvery { deletePgpKey(1L) } returns Outcome.Error("locked", PgpFailure.DeleteKeyPairFailure)
        vm.deleteSelected()
        runCurrent()
        assertEquals("locked", vm.userMessages.tryReceive().getOrNull(), "Retry must reach the deletion use case")
    }

    @Test
    fun `deleting a selection reports what actually went`() = runTest {
        coEvery { deletePgpKey.invoke(1L) } returns Outcome.Success(Unit)
        coEvery { deletePgpKey.invoke(2L) } returns Outcome.Success(Unit)
        coEvery { deletePgpKey.invoke(3L) } returns Outcome.Error("locked", PgpFailure.DeleteKeyPairFailure)
        val vm = newVm()
        vm.toggleSelect(keyPair(1L))
        vm.toggleSelect(keyPair(2L))
        vm.toggleSelect(keyPair(3L))

        vm.deleteSelected()

        assertEquals("Deleted 2 of 3 PGP keys; 1 failed. locked", vm.userMessages.receive())
        assertEquals(emptySet(), vm.selectedIds.value)
    }

    @Test
    fun `a failed developer key import says so`() = runTest {
        coEvery { importDeveloperKey.invoke(ImportDeveloperKey.Mode.Force) } returns
            Outcome.Error("the bundled key did not verify", PgpFailure.ImportKeyFailure)
        val vm = newVm()

        vm.onImportDeveloperKey()

        assertEquals("Failed to import developer key", vm.userMessages.receive())
    }

    private fun keyPair(keyId: Long): PgpKeyPair {
        val publicKey = PgpKey(
            fileName = "ring_$keyId.asc",
            path = "/keys/ring_$keyId.asc",
            type = PgpKeyType.Public,
            keyId = keyId,
            creationTime = 0L,
            expirationTime = null,
            isRevoked = false,
            algorithm = "EDDSA",
            bitStrength = 256,
            userIds = listOf(UserId(name = "Ada", email = "ada@example.com", isRevoked = false)),
            fingerprint = "FP$keyId",
            isMaster = true,
            isSigningKey = true,
            isEncryptionKey = false,
        )
        return PgpKeyPair(publicKey = publicKey, secretKey = publicKey.copy(type = PgpKeyType.Secret))
    }
}
