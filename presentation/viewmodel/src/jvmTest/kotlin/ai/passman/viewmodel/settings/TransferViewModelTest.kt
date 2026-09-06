package ai.passman.viewmodel.settings

import ai.passman.domain.connectivity.GetSyncTargets
import ai.passman.domain.settings.GetIpAddress
import ai.passman.domain.settings.GetLocalAddresses
import ai.passman.domain.settings.HasStagedVault
import ai.passman.domain.settings.HoldReceiveServer
import ai.passman.domain.settings.TransferFile
import ai.passman.domain.settings.model.LocalAddress
import ai.passman.domain.settings.repository.SyncSessionLease
import ai.passman.domain.settings.model.TransferEvent
import ai.passman.domain.settings.persistence.TransferEventPersistence
import ai.passman.viewvo.navigation.Reconcile
import androidx.lifecycle.ViewModelStore
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

/**
 * Covers review finding 3 (a double tap of Receive must not take out a second lease) and its
 * teardown-side counterpart (an `onCleared()` that reads the lease flag before the click
 * coroutine's `NonCancellable` start has actually set it). See [TransferViewModel.onReceiveClick]
 * and [TransferViewModel.onCleared] for the reasoning each fix documents.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class TransferViewModelTest {
    private val transferFile: TransferFile = mockk(relaxed = true)
    private val getIpAddress: GetIpAddress = mockk(relaxed = true)
    private val holdReceiveServer: HoldReceiveServer = mockk(relaxed = true)
    private val lease = CountingLease()
    private val getSyncTargets: GetSyncTargets = mockk(relaxed = true)
    private val transferEventPersistence: TransferEventPersistence = mockk(relaxed = true)
    private val hasStagedVault: HasStagedVault = mockk(relaxed = true)
    private val getLocalAddresses: GetLocalAddresses = mockk(relaxed = true)

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        coEvery { getSyncTargets.invoke(Unit) } returns emptyList()
        coEvery { getIpAddress.invoke(Unit) } returns "192.168.1.5"
        every { transferEventPersistence.events() } returns emptyFlow()
        coEvery { hasStagedVault.invoke(Unit) } returns false
        coEvery { getLocalAddresses.invoke(Unit) } returns CANDIDATES
        coEvery { holdReceiveServer.invoke(Unit) } returns lease
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun newVm() = TransferViewModel(
        transferFile = transferFile,
        getIpAddress = getIpAddress,
        holdReceiveServer = holdReceiveServer,
        getSyncTargets = getSyncTargets,
        transferEventPersistence = transferEventPersistence,
        hasStagedVault = hasStagedVault,
        getLocalAddresses = getLocalAddresses,
        teardownScope = CoroutineScope(UnconfinedTestDispatcher()),
    )

    private fun clear(vm: TransferViewModel) {
        val store = ViewModelStore()
        store.put("transfer", vm)
        store.clear()
    }

    @Test
    fun `a started receive session releases exactly one lease on teardown`() = runTest {
        val vm = newVm()
        vm.onReceiveClick()
        clear(vm)

        coVerify(exactly = 1) { holdReceiveServer.invoke(Unit) }
        assertEquals(1, lease.releases)
    }

    // Releasing twice would take the count to zero under a session still using the shared server.
    @Test
    fun `a second teardown does not release the lease again`() = runTest {
        val vm = newVm()
        vm.onReceiveClick()
        clear(vm)
        clear(vm)

        assertEquals(1, lease.releases)
    }

    @Test
    fun `a failed start releases no lease on teardown`() = runTest {
        coEvery { holdReceiveServer.invoke(Unit) } throws IllegalStateException("bind refused")

        val vm = newVm()
        vm.onReceiveClick()
        clear(vm)

        coVerify(exactly = 1) { holdReceiveServer.invoke(Unit) }
        assertEquals(0, lease.releases)
        assertEquals("bind refused", vm.transferError.value)
        assertNull(vm.isReceiving.value)
    }

    /**
     * Review finding 3: two taps before `isReceiving` ever recomposes the button away must still
     * take out only one lease. The second click has to be dropped while the first is still taking
     * the lease, not merely once the handle is stored - a flag set from inside the first tap's own
     * coroutine would only close the window after the fact, not while it is open.
     */
    @Test
    fun `a double tap of receive takes out only one lease`() = runTest {
        val gate = CompletableDeferred<Unit>()
        coEvery { holdReceiveServer.invoke(Unit) } coAnswers { gate.await(); lease }

        val vm = newVm()
        vm.onReceiveClick()
        vm.onReceiveClick() // dropped: the first tap's job is still active, parked mid-bind

        coVerify(exactly = 1) { holdReceiveServer.invoke(Unit) }

        gate.complete(Unit)
        clear(vm)

        assertEquals(1, lease.releases)
    }

    /**
     * #53d. The only route to the reconcile prompt used to be `TransferEvent.PassFileReceived`, on a
     * rendezvous channel with no replay that this screen collects only while it is composed. A vault
     * staged while the screen was closed - every Sync push, and every reconcile the idle lock
     * interrupted - was therefore unreachable for good. Opening the screen now asks.
     */
    @Test
    fun `a vault staged before the screen opened is offered for reconcile`() = runTest {
        coEvery { hasStagedVault.invoke(Unit) } returns true

        val vm = newVm()

        assertEquals(Reconcile, vm.navigation.receive())
    }

    @Test
    fun `nothing staged leaves the screen where it is`() = runTest {
        coEvery { hasStagedVault.invoke(Unit) } returns false
        coEvery { getLocalAddresses.invoke(Unit) } returns CANDIDATES

        val vm = newVm()

        assertNull(vm.navigation.tryReceive().getOrNull())
    }

    /**
     * Both routes now describe the same one staged file, so a push that lands while the screen is
     * open must not navigate on top of the navigation the directory check already started: the
     * reconcile destination pops this screen off the stack, so a second `Reconcile` would push a
     * second copy of a dialog for a vault the first copy is already consuming.
     */
    @Test
    fun `a staged vault and a live event together open the prompt once`() = runTest {
        coEvery { hasStagedVault.invoke(Unit) } returns true
        every { transferEventPersistence.events() } returns
            flowOf(TransferEvent.PassFileReceived(conflict = true))

        val vm = newVm()

        assertEquals(Reconcile, vm.navigation.receive())
        assertNull(vm.navigation.tryReceive().getOrNull())
    }

    /**
     * #53e. The address the peer is told stays the device's own pick - k2k ranks site-local on the
     * default route first, and nothing here second-guesses it. What changes is that the alternatives
     * are on screen beside it, each labelled with its interface, because on a machine with Docker, a
     * VPN and a real LAN the wrong pick fails silently: a plausible address shown and a peer that
     * never connects.
     */
    @Test
    fun `receive offers the device's own pick with the alternatives beside it`() = runTest {
        val vm = newVm()

        vm.onReceiveClick()

        assertEquals("192.168.1.5", vm.receivingIpAddress.value)
        assertEquals(
            listOf("192.168.1.5 (en0)", "172.17.0.1 (docker0)", "10.8.0.6 (utun4)"),
            vm.localAddresses.value.map { it.label },
        )
    }

    @Test
    fun `picking an alternative changes the address the peer is told to dial`() = runTest {
        val vm = newVm()
        vm.onReceiveClick()

        vm.onAddressSelected("172.17.0.1")

        assertEquals("172.17.0.1", vm.receivingIpAddress.value)
    }

    /** An address that is not one of this device's own is not something a peer can reach it on. */
    @Test
    fun `an address that is not a candidate is ignored`() = runTest {
        val vm = newVm()
        vm.onReceiveClick()

        vm.onAddressSelected("203.0.113.9")

        assertEquals("192.168.1.5", vm.receivingIpAddress.value)
    }

    /** A host that enumerates nothing still shows whatever the device answered with. */
    @Test
    fun `no candidates leaves the device's own answer on screen`() = runTest {
        coEvery { getLocalAddresses.invoke(Unit) } returns emptyList()

        val vm = newVm()
        vm.onReceiveClick()

        assertEquals("192.168.1.5", vm.receivingIpAddress.value)
        assertEquals(emptyList(), vm.localAddresses.value)
    }
}

private class CountingLease : SyncSessionLease {
    var releases = 0
        private set

    override val peerHandshakeComplete: StateFlow<Boolean> = MutableStateFlow(false)

    override suspend fun dropRedundantStagedVault() = Unit

    override suspend fun release() {
        releases++
    }
}

private val CANDIDATES = listOf(
    LocalAddress("192.168.1.5", "en0", siteLocal = true, onDefaultRoute = true),
    LocalAddress("172.17.0.1", "docker0", siteLocal = true, onDefaultRoute = false),
    LocalAddress("10.8.0.6", "utun4", siteLocal = true, onDefaultRoute = false),
)
