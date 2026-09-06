package ai.passman.viewmodel.settings

import ai.passman.logging.KLogger
import ai.passman.domain.base.invoke
import ai.passman.domain.base.model.isSuccessful
import ai.passman.domain.connectivity.GetSyncTargets
import ai.passman.domain.settings.GetIpAddress
import ai.passman.domain.settings.GetLocalAddresses
import ai.passman.domain.settings.HasStagedVault
import ai.passman.domain.settings.HoldReceiveServer
import ai.passman.domain.settings.TransferFile
import ai.passman.domain.settings.repository.SyncSessionLease
import ai.passman.domain.settings.model.LocalAddress
import ai.passman.domain.settings.model.TransferEvent
import ai.passman.domain.settings.persistence.TransferEventPersistence
import ai.passman.viewmodel.base.BaseViewModel
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.Reconcile
import ai.passman.viewvo.navigation.TransferNavigation
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

open class TransferViewModel(
    private val transferFile: TransferFile,
    private val getIpAddress: GetIpAddress,
    private val holdReceiveServer: HoldReceiveServer,
    private val getSyncTargets: GetSyncTargets,
    private val transferEventPersistence: TransferEventPersistence,
    private val hasStagedVault: HasStagedVault,
    private val getLocalAddresses: GetLocalAddresses,
    private val teardownScope: CoroutineScope = CoroutineScope(Dispatchers.Default),
): BaseViewModel() {
    val navigation = Channel<TransferNavigation>(Channel.RENDEZVOUS)
    val isReceiving = MutableStateFlow<Boolean?>(null)
    val receivingIpAddress = MutableStateFlow("")

    /**
     * Every address a peer might reach this device on, for the picker beside [receivingIpAddress].
     *
     * Resolved on Receive rather than on screen entry: it costs an interface enumeration and a
     * routing probe, and the Send half of this screen never shows an address. Empty is a normal
     * answer - a host that enumerates nothing still shows whatever `getIpAddress` returned.
     */
    val localAddresses = MutableStateFlow<List<LocalAddress>>(emptyList())
    val inputAddress = MutableStateFlow("")
    val transferError = MutableStateFlow("")

    private var lease: SyncSessionLease? = null

    private var receiveJob: Job? = null

    // Set before the send that acts on it, not after, so the two routes below cannot both navigate:
    // `navigation` is a rendezvous channel, so a send parks until the screen collects it, and a flag
    // set afterwards would still be false for whichever route arrives during that wait. Both
    // coroutines run on viewModelScope's main dispatcher, so a plain Boolean is enough.
    private var reconcilePrompted = false

    init {
        viewModelScope.launch {
            transferEventPersistence.events().collect { event ->
                when (event) {
                    is TransferEvent.PassFileReceived -> if (event.conflict) {
                        promptReconcile()
                    }
                    TransferEvent.PgpKeysReceived -> Unit
                    TransferEvent.KeystoreReceived -> Unit
                }
            }
        }
        // The event above is the *announcement* that a vault was staged; this is the *state*. They
        // are not interchangeable, because the announcement is delivered on a channel with no replay
        // that only this screen collects while it is composed, so it exists for exactly the arrivals
        // that land during a visit to this screen. Every other arrival - a Sync push, since Sync runs
        // from Settings and this screen is never open for it, and a reconcile the idle lock
        // interrupted, whose capture no event will ever be emitted for again - staged a vault that
        // nothing could reach. Asking on open is what makes those reachable; see HasStagedVault.
        viewModelScope.launch {
            if (hasStagedVault()) promptReconcile()
        }
        viewModelScope.launch {
            inputAddress.value = getSyncTargets().firstOrNull()?.lastHost.orEmpty()
        }
    }

    /**
     * Navigate to the reconcile prompt at most once for this screen's lifetime.
     *
     * Both callers above describe the same single staged file - there is one staging slot, by design
     * (see `VaultStaging`) - so a push landing while the directory check is already navigating must
     * not navigate again. The reconcile destination pops this screen off the back stack, so a second
     * navigation would stack a second dialog over a vault the first one is already consuming.
     */
    private suspend fun promptReconcile() {
        if (reconcilePrompted) return
        reconcilePrompted = true
        navigation.send(Reconcile)
    }

    /** [receiveJob] drops a second tap: two leases would outlive the one handle [lease] keeps. */
    fun onReceiveClick() {
        if (receiveJob?.isActive == true) return
        receiveJob = viewModelScope.launch {
            isReceiving.emit(true)
            // The device's own pick, unchanged: k2k ranks site-local on the default route first
            // and nothing here second-guesses it. The candidate list is offered *beside* that answer
            // rather than derived into it, because getLocalIpAddress has a last-resort platform
            // answer for a host whose candidate list is empty and deriving would discard it.
            val ipAddress = getIpAddress()
            receivingIpAddress.emit(ipAddress)
            localAddresses.emit(getLocalAddresses())
            try {
                lease = holdReceiveServer()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                KLogger.e(e) { "transfer server failed to start" }
                isReceiving.emit(null)
                transferError.emit(e.message ?: "Failed to start the receive server")
            }
        }
    }

    /**
     * Advertise one of the other addresses this device holds.
     *
     * Only an address this device actually enumerated: anything else is not somewhere a peer can
     * reach it, and the field on the *peer's* screen is where an arbitrary address belongs. The
     * default is left exactly where [onReceiveClick] put it until the user picks.
     */
    fun onAddressSelected(address: String) {
        if (localAddresses.value.none { it.address == address }) return
        viewModelScope.launch { receivingIpAddress.emit(address) }
    }

    fun onSendClick() {
        viewModelScope.launch {
            isReceiving.emit(false)
        }
    }

    fun onInputAddressChanged(address: String) {
        viewModelScope.launch {
            inputAddress.emit(address)
        }
    }

    fun onTransferClick() {
        viewModelScope.launch {
            transferError.emit("")
            val outcome = transferFile(inputAddress.value)
            KLogger.i { "transfer file outcome: $outcome" }
            if (outcome.isSuccessful()) {
                navigation.send(Back)
            } else {
                transferError.emit(outcome.message)
            }
        }
    }

    /**
     * On an independent scope because `viewModelScope` is already cancelled here, joining
     * [receiveJob] so the handle is read after the click coroutine has finished storing it.
     */
    override fun onCleared() {
        super.onCleared()
        teardownScope.launch {
            receiveJob?.join()
            val held = lease
            lease = null
            held?.release()
        }
    }
}
