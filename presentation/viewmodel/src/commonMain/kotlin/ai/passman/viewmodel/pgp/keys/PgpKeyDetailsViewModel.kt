package ai.passman.viewmodel.pgp.keys

import ai.passman.logging.KLogger
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.CreatePublicKeyFile
import ai.passman.domain.pgp.ExportPgpPrivateKey
import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.GetPgpPublicKeyPath
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.SubKeyAction
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.pgp.model.UserIdAction
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.domain.settings.ShareFile
import ai.passman.domain.settings.model.ShareFileKind
import ai.passman.domain.settings.model.ShareFileRequest
import ai.passman.viewmodel.base.BaseViewModel
import ai.passman.viewmodel.pgp.launchPgpSubmission
import ai.passman.viewvo.navigation.*
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.launch

open class PgpKeyDetailsViewModel(
    private val keyId: Long,
    private val getPgpKey: GetPgpKey,
    private val getPgpPublicKeyPath: GetPgpPublicKeyPath,
    private val createPublicKeyFile: CreatePublicKeyFile,
    private val exportPgpPrivateKey: ExportPgpPrivateKey,
    private val shareFile: ShareFile,
    private val pgpEventPersistence: PgpEventPersistence,
) : BaseViewModel() {
    val navigation = Channel<PgpDetailsNavigation>()
    val userMessages = Channel<String>(Channel.BUFFERED)
    val pgpKey = MutableStateFlow<PgpKeyPair?>(null)
    val keyUnavailable = MutableStateFlow(false)

    data class PendingShare(val request: ShareFileRequest, val unreadableFiles: List<String> = emptyList())

    /** Share or export waiting on the user's confirmation dialog; null when none is pending. */
    val pendingShare = MutableStateFlow<PendingShare?>(null)
    private var shareGeneration = 0L

    /** True while the export flow is waiting for the key's passphrase. */
    val exportPassphraseRequested = MutableStateFlow(false)

    val creatingPublicKeyFile = MutableStateFlow(false)

    init {
        viewModelScope.launch {
            // Subscribe before the first read and serialize refreshes so a late read cannot restore a deleted key.
            pgpEventPersistence.events().onSubscription { refreshKey() }.collect { refreshKey() }
        }
    }

    private suspend fun refreshKey() {
        val key = catchingCancellable { getPgpKey(keyId) }.getOrElse {
            userMessages.send("Could not load this key")
            return
        }
        if (key != pgpKey.value) onShareDismissed()
        pgpKey.value = key
        keyUnavailable.value = key == null
        if (key == null) {
            exportPassphraseRequested.value = false
        }
    }

    private fun withKey(action: suspend (PgpKeyPair) -> Unit) = viewModelScope.launch {
        pgpKey.value?.let { action(it) }
    }

    fun onToolsClicked() = withKey { navigation.send(PgpToolAction(keyId)) }

    fun onAddUserId() = withKey { navigation.send(AddUserId(keyId)) }

    fun onAddSubKey() = withKey { navigation.send(AddSubKey(keyId)) }

    private fun navigateForSubKey(displayed: PgpKey, selected: PgpKey, event: (String) -> PgpDetailsNavigation) =
        withKey { key ->
            val current = key.publicKey
            if (current.fingerprint != displayed.fingerprint || current.subKeys != displayed.subKeys) return@withKey
            if (selected !in current.subKeys) return@withKey
            navigation.send(event(selected.keyId.toString()))
        }

    private fun navigateForUserId(displayed: PgpKey, selected: UserId, event: (String) -> PgpDetailsNavigation) =
        withKey { key ->
            val current = key.publicKey
            if (current.fingerprint != displayed.fingerprint || current.userIds != displayed.userIds) return@withKey
            if (selected !in current.userIds) return@withKey
            navigation.send(event(selected.wireForm()))
        }

    fun onRemoveSubKey(displayed: PgpKey, selected: PgpKey) =
        navigateForSubKey(displayed, selected) { ModifySubKey(keyId, it, SubKeyAction.REMOVE) }

    fun onRevokeSubKey(displayed: PgpKey, selected: PgpKey) =
        navigateForSubKey(displayed, selected) { ModifySubKey(keyId, it, SubKeyAction.REVOKE) }

    fun onRevokeUserId(displayed: PgpKey, selected: UserId) =
        navigateForUserId(displayed, selected) { RevokeUserId(keyId, it, UserIdAction.REVOKE) }

    fun onRemoveUserId(displayed: PgpKey, selected: UserId) =
        navigateForUserId(displayed, selected) { RemoveUserId(keyId, it, UserIdAction.REMOVE) }

    fun onChangeExpirationDate() = withKey { navigation.send(ChangeExpiryKey(keyId)) }

    fun onChangeExpirationDateSub(displayed: PgpKey, selected: PgpKey) =
        navigateForSubKey(displayed, selected) { ChangeExpirySubKey(keyId) }

    fun onChangePassword() = withKey {
        navigation.send(ChangePassword(keyId))
    }

    fun onShareKeyClick() = withKey { key ->
        onShareDismissed()
        val generation = shareGeneration
        // Hold only the exported copy for confirmation. The original may also contain secret
        // keys, and sync can replace it while the dialog is open.
        when (val outcome = getPgpPublicKeyPath(keyId)) {
            is Outcome.Success -> {
                if (pgpKey.value != key || generation != shareGeneration) return@withKey
                val request = ShareFileRequest(
                    filePath = outcome.value,
                    displayName = keyDisplayName(),
                    kind = ShareFileKind.PublicKeyOnly,
                )
                pendingShare.value = PendingShare(request)
            }
            is Outcome.Error -> {
                KLogger.e { "share refused, no public key ring file" }
                userMessages.send("Can't share: no standalone public key ring file exists for this key")
            }
        }
    }

    fun onCreatePublicKeyFile() {
        val fingerprint = pgpKey.value?.publicKey?.fingerprint ?: return
        launchPgpSubmission(creatingPublicKeyFile) {
            if (pgpKey.value?.publicKey?.fingerprint != fingerprint) return@launchPgpSubmission
            val fallback = "Could not create the public key file."
            val message = when (val outcome = catchingCancellable { createPublicKeyFile(keyId) }.getOrNull()) {
                is Outcome.Success -> "Public key file created."
                is Outcome.Error -> outcome.message.ifBlank { fallback }
                null -> fallback
            }
            userMessages.send(message)
        }
    }

    fun onExportPrivateKeyClick() {
        if (pgpKey.value != null) exportPassphraseRequested.value = true
    }

    fun onExportPassphraseDismissed() {
        exportPassphraseRequested.value = false
    }

    fun onExportPassphraseEntered(passphrase: String) {
        exportPassphraseRequested.value = false
        onShareDismissed()
        val generation = shareGeneration
        withKey { key ->
            if (generation != shareGeneration) return@withKey
            when (val outcome = exportPgpPrivateKey(ExportPgpPrivateKey.Request(keyId, passphrase))) {
                is Outcome.Success -> {
                    val export = outcome.value
                    if (pgpKey.value != key || generation != shareGeneration) {
                        exportPgpPrivateKey.discard(export.path)
                        return@withKey
                    }
                    val request = ShareFileRequest(
                        filePath = export.path,
                        displayName = keyDisplayName(),
                        kind = ShareFileKind.PrivateKey,
                    )
                    pendingShare.value = PendingShare(request, export.unreadableFiles)
                }
                is Outcome.Error -> {
                    KLogger.e { "private key export refused" }
                    userMessages.send(
                        if (outcome.cause == PgpFailure.WrongPassword) {
                            val warning = outcome.message.substringAfter(PgpFailure.WrongPassword.MESSAGE, "")
                            "That passphrase did not unlock this key — private key not exported$warning"
                        } else {
                            "Can't export private key: ${outcome.message}"
                        }
                    )
                }
            }
        }
    }

    fun onShareConfirmed() {
        val request = pendingShare.value?.request ?: return
        pendingShare.value = null
        viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            var offered = false
            try {
                if (pgpKey.value == null) return@launch
                offered = catchingCancellable { shareFile(request) }.getOrDefault(false)
            } finally {
                if (!offered) discardPrivateCopy(request)
            }
            if (!offered) userMessages.send("Can't share ${request.displayName}: the file could not be offered")
        }
    }

    private fun discardPrivateCopy(request: ShareFileRequest) {
        if (request.kind == ShareFileKind.PrivateKey) exportPgpPrivateKey.discard(request.filePath)
    }

    fun onShareDismissed() {
        shareGeneration++
        pendingShare.value?.request?.let(::discardPrivateCopy)
        pendingShare.value = null
    }

    override fun onCleared() {
        onShareDismissed()
        super.onCleared()
    }

    /** Blank-guarded display name for share titles and dialogs; also used by the screen. */
    fun keyDisplayName(): String {
        val key = pgpKey.value?.publicKey
        return key?.userIds?.firstOrNull()?.name?.takeIf { it.isNotBlank() }
            ?: key?.fileName?.takeIf { it.isNotBlank() }
            ?: "PGP key"
    }

    fun onDeleteKeyClick() = withKey {
        navigation.send(KeyDeleted(keyId))
    }
}
