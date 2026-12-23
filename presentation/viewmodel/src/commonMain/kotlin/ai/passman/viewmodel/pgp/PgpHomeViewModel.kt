package ai.passman.viewmodel.pgp

import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.invoke
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.base.model.isSuccessful
import ai.passman.domain.connectivity.GetSyncTargets
import ai.passman.domain.connectivity.UpdateTrustedDeviceHost
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.pgp.DeletePgpKey
import ai.passman.domain.pgp.GetAllPgpKeys
import ai.passman.domain.pgp.ImportDeveloperKey
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.settings.SyncPgpKeys
import ai.passman.domain.settings.model.SyncSessionState
import ai.passman.viewmodel.base.BaseViewModel
import ai.passman.viewmodel.base.buildDeleteMessage
import ai.passman.viewmodel.sync.SyncTargetPicker
import ai.passman.viewvo.navigation.PgpHomeNavigation
import ai.passman.viewvo.navigation.PgpKeyDetails
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

open class PgpHomeViewModel(
    private val getAllKeys: GetAllPgpKeys,
    private val syncPgpKeys: SyncPgpKeys,
    getSyncTargets: GetSyncTargets,
    updateTrustedDeviceHost: UpdateTrustedDeviceHost,
    private val deletePgpKey: DeletePgpKey,
    private val importDeveloperKey: ImportDeveloperKey,
) : BaseViewModel() {
    val navigation = Channel<PgpHomeNavigation>()
    val userMessages = Channel<String>(Channel.BUFFERED)

    val keys = MutableStateFlow(listOf<PgpKeyPair>())
    val isLoading = MutableStateFlow(true)
    val syncSessionState = MutableStateFlow<SyncSessionState>(SyncSessionState.Idle)
    val syncTargetPicker = SyncTargetPicker(getSyncTargets, updateTrustedDeviceHost)
    val isDeleting = MutableStateFlow(false)
    val selectedIds = MutableStateFlow<Set<Long>>(emptySet())
    val inSelectionMode: StateFlow<Boolean> = selectedIds
        .map { it.isNotEmpty() }
        .stateIn(viewModelScope, SharingStarted.Eagerly, false)
    private var syncJob: Job? = null

    init {
        viewModelScope.launch {
            getAllKeys().collect { keyList ->
                // Selection and navigation use numeric IDs. A refresh may change what an ID identifies.
                val byId = keyList.groupBy { it.publicKey.keyId }
                val previous = keys.value.associate { it.publicKey.keyId to it.publicKey.fingerprint }
                selectedIds.value = selectedIds.value.filterTo(mutableSetOf()) { id ->
                    val updated = byId[id]?.singleOrNull() ?: return@filterTo false
                    previous[id] == updated.publicKey.fingerprint
                }
                keys.emit(keyList)
                isLoading.emit(false)
            }
        }
    }

    private fun ambiguous(key: PgpKeyPair): Boolean {
        val matches = keys.value.filter { it.publicKey.keyId == key.publicKey.keyId }
        if (matches.size <= 1 && matches.all { it.publicKey.fingerprint == key.publicKey.fingerprint }) return false
        userMessages.trySend("This key ID no longer identifies one certificate. Check the imported keys.")
        return true
    }

    fun onKeyClicked(key: PgpKeyPair) {
        if (ambiguous(key)) return
        if (inSelectionMode.value) {
            toggleSelect(key)
        } else {
            viewModelScope.launch {
                navigation.send(PgpKeyDetails(key.publicKey.keyId))
            }
        }
    }

    fun onKeyLongPress(key: PgpKeyPair) {
        toggleSelect(key)
    }

    fun toggleSelect(key: PgpKeyPair) {
        if (ambiguous(key)) return
        val id = key.publicKey.keyId
        val current = selectedIds.value
        selectedIds.value = if (id in current) current - id else current + id
    }

    fun exitSelection() {
        selectedIds.value = emptySet()
    }

    fun deleteSelected() {
        val ids = selectedIds.value
        if (ids.isEmpty()) return
        launchPgpSubmission(isDeleting) {
            val failures = ids.mapNotNull { id ->
                catchingCancellable { deletePgpKey(id) }.getOrElse {
                    Outcome.Error("Could not delete the PGP key.", PgpFailure.DeleteKeyPairFailure)
                } as? Outcome.Error
            }
            selectedIds.update { it - ids }
            val summary = buildDeleteMessage(ids.size - failures.size, failures.size, ids.size, "PGP key")
            val first = failures.firstOrNull()
            val message = when {
                first == null -> summary
                ids.size == 1 -> first.message.ifBlank { summary }
                else -> buildString {
                    append(summary)
                    if (failures.any { it.cause == PgpFailure.PartialKeyDeletion }) {
                        append(". At least one key may be only partially deleted")
                    }
                    append(". ")
                    append(first.message.ifBlank { "Could not delete the PGP key." })
                }
            }
            userMessages.send(message)
        }
    }

    /**
     * The explicit "Import developer key" menu action: re-imports unconditionally (Force), so a
     * user who deleted the key — auto-import never resurrects it — can still get it back.
     */
    fun onImportDeveloperKey() {
        viewModelScope.launch {
            val outcome = runCatching { importDeveloperKey(ImportDeveloperKey.Mode.Force) }.getOrNull()
            userMessages.send(
                if (outcome != null && outcome.isSuccessful()) {
                    "Developer key imported"
                } else {
                    "Failed to import developer key"
                },
            )
        }
    }

    fun onSyncClick() {
        val state = syncSessionState.value
        val visiblyActive = state is SyncSessionState.AwaitingPeer || state is SyncSessionState.Syncing
        if (visiblyActive) {
            syncJob?.cancel()
            syncJob = null
            syncSessionState.value = SyncSessionState.Idle
            return
        }
        // Cancel any lingering hold-open job from a previous session before starting a new one.
        syncJob?.cancel()
        syncJob = null
        viewModelScope.launch {
            syncTargetPicker.requestSync { startSession(it) }
        }
    }

    fun onSyncTargetChosen(device: TrustedDevice) {
        syncTargetPicker.dismiss()
        viewModelScope.launch {
            // Join, not just cancel: a restart outrunning its predecessor's release caused this bug.
            syncJob?.cancelAndJoin()
            startSession(device)
        }
    }

    fun onSyncTargetHostEdited(device: TrustedDevice, host: String) {
        viewModelScope.launch { syncTargetPicker.editHost(device.name, host) }
    }

    /** Error-snackbar action: reopen the chooser so a dead address can be fixed or swapped. */
    fun onChooseDeviceRequest() {
        viewModelScope.launch { syncTargetPicker.open() }
    }

    fun acknowledgeSyncState() {
        syncSessionState.value = SyncSessionState.Idle
    }

    /**
     * Runs the session against the chosen record, not its address. [TrustedDevice] has no id — the
     * name is its identity key — and two pairings can hold the same `lastHost`, so handing the
     * session a bare host let everything downstream (the last-sync stamp, the mTLS pin, the sync log
     * row) re-resolve it to a first match that need not be the device the user tapped.
     */
    private fun startSession(device: TrustedDevice) {
        syncJob = viewModelScope.launch {
            syncPgpKeys(device).collect { syncSessionState.value = it }
        }
    }
}
