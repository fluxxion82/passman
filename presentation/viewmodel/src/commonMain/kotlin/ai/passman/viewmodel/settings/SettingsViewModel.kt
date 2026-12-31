package ai.passman.viewmodel.settings

import ai.passman.domain.base.invoke
import ai.passman.domain.initialization.GetAppVersion
import ai.passman.domain.settings.GetClipboardExpiry
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.settings.GetThemeMode
import ai.passman.domain.settings.ListOlderVaultCopies
import ai.passman.domain.settings.ObserveVaultMessages.Companion.UNFINISHED_UPGRADE
import ai.passman.domain.settings.ObserveVaultMessages.Companion.UPGRADE_SUCCEEDED
import ai.passman.domain.settings.RemoveOlderVaultCopies
import ai.passman.domain.settings.SetClipboardExpiry
import ai.passman.domain.settings.SetThemeMode
import ai.passman.domain.settings.GetPortableVaultAccess
import ai.passman.domain.settings.UpgradePortableVaultRecovery
import ai.passman.domain.settings.model.OlderVaultCopies
import ai.passman.domain.settings.model.OlderVaultCopy
import ai.passman.domain.settings.model.OlderVaultCopyStatus
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.ClipboardExpiry
import ai.passman.domain.settings.model.PortableVaultUpgradeProposal
import ai.passman.domain.settings.model.ThemeMode
import ai.passman.domain.user.ChangeUserPassword
import ai.passman.domain.user.GetBiometricUnlockState
import ai.passman.domain.user.SetBiometricUnlock
import ai.passman.domain.user.VerifyMasterPassword
import ai.passman.domain.user.lock.ObserveSessionLock
import ai.passman.domain.user.models.BiometricAvailability
import ai.passman.domain.user.models.BiometricUnlockState
import ai.passman.domain.base.model.Outcome
import ai.passman.viewmodel.base.BaseViewModel
import ai.passman.viewvo.navigation.SettingsNavigation
import androidx.lifecycle.viewModelScope
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

open class SettingsViewModel(
    val changeUserPassword: ChangeUserPassword,
    private val getClipboardExpiry: GetClipboardExpiry,
    private val setClipboardExpiry: SetClipboardExpiry,
    private val getThemeMode: GetThemeMode,
    private val setThemeMode: SetThemeMode,
    private val getBiometricUnlockState: GetBiometricUnlockState,
    private val setBiometricUnlock: SetBiometricUnlock,
    private val getAppVersion: GetAppVersion,
    private val verifyMasterPassword: VerifyMasterPassword,
    private val observeSessionLock: ObserveSessionLock,
    private val getPortableVaultAccess: GetPortableVaultAccess? = null,
    private val copyToClipboard: CopyToClipboard? = null,
    private val upgradePortableVaultRecovery: UpgradePortableVaultRecovery? = null,
    private val listOlderVaultCopies: ListOlderVaultCopies? = null,
    private val removeOlderVaultCopies: RemoveOlderVaultCopies? = null,
) : BaseViewModel() {
    val navigation = Channel<SettingsNavigation>(Channel.RENDEZVOUS)
    val userMessages = Channel<String>(Channel.BUFFERED)
    val oldPassword = MutableStateFlow("")
    val newPassword = MutableStateFlow("")
    val confirmNewPassword = MutableStateFlow("")

    /**
     * Whether the change-password dialog is up, held here rather than in the composable because the
     * only thing allowed to close it is a *successful* change — see [onChangePasswordClicked].
     */
    val changePasswordDialogVisible = MutableStateFlow(false)

    /**
     * True from the moment the change is handed to the use case until its outcome is known.
     *
     * The UI blocks on this: no dismiss, no back-press, no second submit. A master-password change
     * is two Argon2id derivations plus a staged keyring verify — seconds of work — and this
     * ViewModel dies with the back stack. A user who logged out mid-change had the job cancelled
     * under it and was told nothing, while the repository correctly threw the staged keyring away;
     * the password had not changed but the user believed it had.
     */
    val isChangingPassword = MutableStateFlow(false)

    /**
     * Why the last change failed, shown inside the dialog.
     *
     * The message also goes to [userMessages] as it always has, but a snackbar is drawn in the
     * screen's window and the dialog is a window in front of it — now that a failure keeps the
     * dialog up, the dialog is the only place the user can actually read the reason.
     */
    val changePasswordError = MutableStateFlow<String?>(null)

    /**
     * Shown as on until the stored value arrives, which is also what it is by default — the toggle
     * never renders as "off" for an install that has the expiry switched on.
     */
    val clipboardExpiryEnabled = MutableStateFlow(ClipboardExpiry.Default.enabled)

    /**
     * Published so the settings copy can state the real timeout rather than a number baked into a
     * string that goes stale the moment the duration is tuned.
     */
    val clipboardExpirySeconds = MutableStateFlow(ClipboardExpiry.Default.duration.inWholeSeconds)
    val themeMode = MutableStateFlow(ThemeMode.System)

    /**
     * Empty until the read lands, and empty is what the row renders as nothing at all — a build
     * line that flashes a placeholder is worse than one that appears a frame late.
     */
    val appVersion = MutableStateFlow("")
    val portableVaultAccess = MutableStateFlow<PortableVaultAccess?>(null)
    val portableVaultDialogVisible = MutableStateFlow(false)
    private val proposal = MutableStateFlow<PortableVaultUpgradeProposal?>(null)
    val recoveryProposal = proposal.asStateFlow()
    val isUpgradingRecovery = MutableStateFlow(false)
    val recoveryUpgradeError = MutableStateFlow<String?>(null)

    private var copyReview: OlderVaultCopies? = null
    private val copies = MutableStateFlow<List<OlderVaultCopy>?>(null)
    val olderVaultCopies = copies.asStateFlow()
    val reviewingOlderVaultCopies = MutableStateFlow(false)
    val removingOlderVaultCopies = MutableStateFlow(false)
    val olderVaultCopiesError = MutableStateFlow<String?>(null)

    /** True while the master-password prompt is up, which is until the recovery details or the copies are read. */
    val pendingRecoveryReveal = MutableStateFlow(false)
    val recoveryPasswordError = MutableStateFlow<String?>(null)
    private var revealGeneration = 0L
    private var revealJob: Job? = null
    private var upgradeJob: Job? = null
    private var unreportedCommitFailure = false

    /**
     * Enrolment state for the signed-in account.
     *
     * Starts as [BiometricUnlockState.Unsupported] rather than "available but off": the startup
     * read is suspending, and a row that appears a frame later is better than one that appears
     * switched off on a device that turns out to have no sensor at all.
     */
    val biometricUnlock = MutableStateFlow(BiometricUnlockState.Unsupported)

    /**
     * Turning it ON opens this; turning it off does not.
     *
     * Enrolment stores a copy of the master password, so it may only happen at a moment the user
     * has just proved they know it — which on a screen reachable from an already-unlocked session
     * means asking again. Turning it off destroys a secret and needs no such proof.
     */
    val biometricPasswordDialogVisible = MutableStateFlow(false)
    val biometricPassword = MutableStateFlow("")

    /** Set while the system prompt is up. The dialog blocks on it for the same reason the
     * change-password dialog blocks on [isChangingPassword]: leaving kills the ViewModel. */
    val isEnrollingBiometric = MutableStateFlow(false)

    /** Why the last enrolment failed, shown in the dialog rather than only as a snackbar. */
    val biometricUnlockError = MutableStateFlow<String?>(null)

    /** Kept whole so toggling the flag preserves whatever duration is configured. */
    private var clipboardExpiry = ClipboardExpiry.Default

    /**
     * Set the moment the user touches the toggle, and never unset. The startup read is a suspending
     * call, so a user who reaches the switch before it lands would otherwise have their choice
     * overwritten by the value that was stored *before* they made it — the switch would flip back
     * under their finger, and the write they triggered would look like it failed.
     */
    private var expiryChangedByUser = false
    private var themeChangedByUser = false
    private var biometricChangedByUser = false

    init {
        // Consume any replayed lock before the first prompt can open.
        viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            observeSessionLock().collect { invalidateReveal() }
        }
        viewModelScope.launch {
            val stored = getClipboardExpiry()
            // Stale by the time it arrived: the user has since said what they want, and their
            // choice is already on its way to the store.
            if (expiryChangedByUser) return@launch
            clipboardExpiry = stored
            clipboardExpiryEnabled.value = stored.enabled
            clipboardExpirySeconds.value = stored.duration.inWholeSeconds
        }
        viewModelScope.launch {
            val stored = getThemeMode()
            if (themeChangedByUser) return@launch
            themeMode.value = stored
        }
        viewModelScope.launch {
            appVersion.value = getAppVersion()
        }
        refreshBiometricUnlock()
    }

    private fun refreshBiometricUnlock() {
        viewModelScope.launch {
            val state = getBiometricUnlockState(GetBiometricUnlockState.Request.ForSignedInUser)
            // Same staleness rule as the clipboard toggle, but applied to half the value: only
            // `enrolled` can be stale, because only `enrolled` is something the user may have
            // changed while the read was in flight. Availability is a device fact they cannot
            // touch from here — dropping it would leave the row hidden for the rest of the screen's
            // life on the strength of one early tap.
            biometricUnlock.value = if (biometricChangedByUser) {
                biometricUnlock.value.copy(availability = state.availability)
            } else {
                state
            }
        }
    }

    fun onOldPasswordChanged(oldPass: String) {
        // The message described the values as they were; the user is changing them.
        changePasswordError.value = null
        oldPassword.value = oldPass
    }

    fun onNewPasswordChanged(newPass: String) {
        changePasswordError.value = null
        newPassword.value = newPass
    }

    fun onConfirmNewPasswordChanged(confirmNewPass: String) {
        changePasswordError.value = null
        confirmNewPassword.value = confirmNewPass
    }

    fun onClipboardExpiryToggled(enabled: Boolean) {
        expiryChangedByUser = true
        clipboardExpiryEnabled.value = enabled
        viewModelScope.launch {
            clipboardExpiry = clipboardExpiry.copy(enabled = enabled)
            setClipboardExpiry(clipboardExpiry)
        }
    }

    /**
     * The switch does not move here on the way ON, and that is deliberate: it reports enrolment,
     * and nothing is enrolled until the password has been verified and a prompt has been answered.
     * A switch that flipped on tap and back on failure would read as a bug.
     */
    fun onBiometricUnlockToggled(enabled: Boolean) {
        biometricChangedByUser = true
        biometricUnlockError.value = null
        if (enabled) {
            biometricPassword.value = ""
            biometricPasswordDialogVisible.value = true
            return
        }
        viewModelScope.launch {
            setBiometricUnlock(SetBiometricUnlock.Request.Disable)
            biometricUnlock.value = biometricUnlock.value.copy(enrolled = false)
            userMessages.send("Biometric unlock turned off")
        }
    }

    fun onBiometricPasswordChanged(password: String) {
        biometricUnlockError.value = null
        biometricPassword.value = password
    }

    /** Ignored while the system prompt is up — see [isEnrollingBiometric]. */
    fun onBiometricDialogDismissed() {
        if (isEnrollingBiometric.value) return
        biometricPasswordDialogVisible.value = false
        biometricPassword.value = ""
    }

    fun onBiometricEnrollConfirmed() {
        if (isEnrollingBiometric.value) return
        biometricUnlockError.value = null
        isEnrollingBiometric.value = true
        viewModelScope.launch {
            try {
                when (val outcome = setBiometricUnlock(SetBiometricUnlock.Request.Enable(biometricPassword.value))) {
                    is Outcome.Success -> {
                        biometricPasswordDialogVisible.value = false
                        // Cleared on the way out, not on the way in: the string is the master
                        // password and there is no reason for it to outlive the enrolment.
                        biometricPassword.value = ""
                        // Stated outright rather than copied onto whatever is there: enrolment only
                        // succeeds when the device can authenticate, so a success settles both
                        // halves — including on the startup read that has not landed yet.
                        biometricUnlock.value = BiometricUnlockState(BiometricAvailability.Available, enrolled = true)
                        userMessages.send("Biometric unlock turned on")
                    }
                    is Outcome.Error -> {
                        biometricUnlockError.value = outcome.message
                        userMessages.send(outcome.message)
                    }
                }
            } finally {
                isEnrollingBiometric.value = false
            }
        }
    }

    fun onThemeModeSelected(mode: ThemeMode) {
        themeChangedByUser = true
        themeMode.value = mode
        viewModelScope.launch {
            setThemeMode(mode)
        }
    }

    fun onChangePasswordDialogOpened() {
        clearPasswordFields()
        changePasswordError.value = null
        changePasswordDialogVisible.value = true
    }

    /**
     * Ignored while a change is in flight. The dialog is the only thing keeping the user on this
     * screen, and leaving it is what kills the ViewModel — and with it the change.
     */
    fun onChangePasswordDialogDismissed() {
        if (isChangingPassword.value) return
        changePasswordDialogVisible.value = false
        clearPasswordFields()
        changePasswordError.value = null
    }

    private fun clearPasswordFields() {
        oldPassword.value = ""
        newPassword.value = ""
        confirmNewPassword.value = ""
    }

    fun onChangePasswordClicked() {
        // A second submit would run a second change against credentials the first one is in the
        // middle of replacing.
        if (isChangingPassword.value) return
        val request = ChangeUserPassword.ChangePasswordRequest(oldPassword.value, newPassword.value)
        if (request.newPassword != confirmNewPassword.value) {
            changePasswordError.value = "Passwords do not match"
            return
        }
        changePasswordError.value = null
        isChangingPassword.value = true
        viewModelScope.launch {
            try {
                when (val outcome = changeUserPassword(request)) {
                    is Outcome.Success -> {
                        // Only a success closes the dialog: an error has to stay in front of the
                        // user with the fields they typed and the reason it failed.
                        changePasswordDialogVisible.value = false
                        clearPasswordFields()
                        // The repository retires the biometric enrolment as part of a successful
                        // change — the wrapped copy holds the password that was just replaced. Say
                        // so here, or the switch keeps claiming an enrolment that no longer exists.
                        biometricUnlock.value = biometricUnlock.value.copy(enrolled = false)
                        userMessages.send("Master password changed")
                    }
                    is Outcome.Error -> {
                        changePasswordError.value = outcome.message
                        userMessages.send(outcome.message)
                    }
                }
            } finally {
                isChangingPassword.value = false
            }
        }
    }

    fun onTransferClick() {
        viewModelScope.launch {
            navigation.send(SettingsNavigation.Transfer(false))
        }
    }

    fun onPortableVaultAccessClicked() {
        invalidateReveal()
        if (getPortableVaultAccess == null) {
            viewModelScope.launch { userMessages.send("Portable vault recovery is unavailable") }
            return
        }
        pendingRecoveryReveal.value = true
    }

    fun onOlderVaultCopiesClicked() {
        invalidateReveal()
        if (listOlderVaultCopies == null || removeOlderVaultCopies == null) {
            viewModelScope.launch { userMessages.send("Older vault copies are unavailable") }
            return
        }
        reviewingOlderVaultCopies.value = true
        pendingRecoveryReveal.value = true
    }

    fun onRecoveryPasswordDismissed() = invalidateReveal()

    private fun invalidateReveal() {
        // Key derivation can still return after cancellation.
        revealGeneration++
        if (unreportedCommitFailure) {
            unreportedCommitFailure = false
            userMessages.trySend(UNFINISHED_UPGRADE)
        }
        revealJob?.cancel()
        revealJob = null
        copyReview = null
        copies.value = null
        reviewingOlderVaultCopies.value = false
        removingOlderVaultCopies.value = false
        olderVaultCopiesError.value = null
        pendingRecoveryReveal.value = false
        recoveryPasswordError.value = null
        portableVaultDialogVisible.value = false
        portableVaultAccess.value = null
        proposal.value = null
        recoveryUpgradeError.value = null
        isUpgradingRecovery.value = false
    }

    override fun onCleared() {
        invalidateReveal()
        super.onCleared()
    }

    /**
     * Verifies the master password and only then asks for the recovery material, so a wrong password
     * learns nothing — not even whether this profile has any.
     */
    fun onRecoveryPasswordEntered(password: String) {
        if (!pendingRecoveryReveal.value || revealJob?.isActive == true) return
        val generation = revealGeneration
        revealJob = viewModelScope.launch {
            val verified = verifyMasterPassword(password)
            if (generation != revealGeneration || !isActive) return@launch
            if (!verified) {
                recoveryPasswordError.value = "That is not your master password."
                return@launch
            }
            recoveryPasswordError.value = null
            // An upgrade can outlive its dialog and replace the password we would read.
            upgradeJob?.join()
            if (generation != revealGeneration || !isActive) return@launch
            if (reviewingOlderVaultCopies.value) {
                val outcome = listOlderVaultCopies?.invoke() ?: return@launch
                if (generation != revealGeneration || !isActive) return@launch
                pendingRecoveryReveal.value = false
                when (outcome) {
                    is Outcome.Success -> {
                        copyReview = outcome.value
                        copies.value = outcome.value.files
                    }
                    is Outcome.Error -> userMessages.send(outcome.message)
                }
                return@launch
            }
            val outcome = getPortableVaultAccess?.invoke() ?: return@launch
            if (generation != revealGeneration || !isActive) return@launch
            pendingRecoveryReveal.value = false
            when (outcome) {
                is Outcome.Success -> {
                    portableVaultAccess.value = outcome.value
                    portableVaultDialogVisible.value = true
                }
                is Outcome.Error -> userMessages.send(outcome.message)
            }
        }
    }

    fun onOlderVaultCopiesConfirmed(chosen: Set<String> = emptySet()) {
        val review = copyReview ?: return
        val remove = removeOlderVaultCopies ?: return
        if (review.files.none { it.isMarkedForRemoval(chosen) }) return
        copyReview = null
        removingOlderVaultCopies.value = true
        val generation = revealGeneration
        revealJob = viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            val outcome = try {
                remove(review, chosen)
            } catch (cancelled: CancellationException) {
                if (generation == revealGeneration) invalidateReveal()
                throw cancelled
            }
            if (!isActive || generation != revealGeneration) return@launch
            when (outcome) {
                is Outcome.Success -> copies.value = outcome.value
                is Outcome.Error -> {
                    olderVaultCopiesError.value = outcome.message
                    copies.value = review.files.map {
                        when (it.status) {
                            OlderVaultCopyStatus.Ready, OlderVaultCopyStatus.HasOwnEntries -> it.copy(status = OlderVaultCopyStatus.Kept)
                            else -> it
                        }
                    }
                }
            }
            removingOlderVaultCopies.value = false
        }
    }

    fun onSettingsLeft() = invalidateReveal()

    fun onSettingsDisposed() {
        // A configuration change recreates the screen while the same removal is running.
        if (!removingOlderVaultCopies.value) invalidateReveal()
    }

    fun onPortableVaultDialogDismissed() = invalidateReveal()

    fun onPortableVaultRecoveryCopyClicked() {
        if (isUpgradingRecovery.value) return
        val recoveryPassword = proposal.value?.phrase ?: portableVaultAccess.value?.recoveryPassword ?: return
        copyRecoverySecret(recoveryPassword)
    }

    fun onPreviousRecoveryPasswordCopyClicked() {
        if (isUpgradingRecovery.value) return
        val previous = portableVaultAccess.value?.previousRecoveryPassword ?: return
        copyRecoverySecret(previous)
    }

    private fun copyRecoverySecret(recoveryPassword: String) {
        val copy = copyToClipboard ?: run {
            viewModelScope.launch { userMessages.send("Clipboard access is unavailable") }
            return
        }
        viewModelScope.launch {
            copy(recoveryPassword)
            userMessages.send("Recovery secret copied")
        }
    }

    fun onPortableVaultRecoveryUpgradeClicked() {
        if (!portableVaultDialogVisible.value || isUpgradingRecovery.value) return
        if (portableVaultAccess.value?.canUpgrade != true) return
        val upgrade = upgradePortableVaultRecovery ?: run {
            viewModelScope.launch { userMessages.send("Recovery phrase upgrade is unavailable") }
            return
        }
        val generation = revealGeneration
        recoveryUpgradeError.value = null
        isUpgradingRecovery.value = true
        revealJob = viewModelScope.launch {
            val outcome = upgrade.propose()
            if (!isActive || generation != revealGeneration) return@launch
            portableVaultAccess.value = null
            when (outcome) {
                is Outcome.Success -> {
                    proposal.value = outcome.value
                    isUpgradingRecovery.value = false
                }
                is Outcome.Error -> refreshRecovery(generation, outcome.message)
            }
        }
    }

    fun onPortableVaultRecoveryUpgradeConfirmed() {
        if (!portableVaultDialogVisible.value || isUpgradingRecovery.value) return
        val saved = proposal.value ?: return
        val upgrade = upgradePortableVaultRecovery ?: return
        val generation = revealGeneration
        proposal.value = null
        portableVaultAccess.value = null
        isUpgradingRecovery.value = true
        // Dismissal clears the screen but must not interrupt a confirmed write.
        upgradeJob = viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            val outcome = upgrade.commit(saved)
            if (!isActive) return@launch
            if (generation != revealGeneration) {
                val message = when (outcome) {
                    is Outcome.Success -> UPGRADE_SUCCEEDED
                    is Outcome.Error -> UNFINISHED_UPGRADE
                }
                userMessages.send(message)
                return@launch
            }
            unreportedCommitFailure = outcome is Outcome.Error
            revealJob = viewModelScope.launch {
                refreshRecovery(generation, (outcome as? Outcome.Error)?.message)
            }
        }
    }

    // A failed proposal can still convert the vault, and a failed commit can install the phrase.
    private suspend fun refreshRecovery(generation: Long, error: String?) {
        val outcome = getPortableVaultAccess?.invoke() ?: return
        if (!currentCoroutineContext().isActive || generation != revealGeneration) return
        unreportedCommitFailure = false
        isUpgradingRecovery.value = false
        when (outcome) {
            is Outcome.Success -> {
                portableVaultAccess.value = outcome.value
                recoveryUpgradeError.value = error
                if (error != null) userMessages.send(error)
            }
            is Outcome.Error -> {
                portableVaultDialogVisible.value = false
                userMessages.send(if (error == null) outcome.message else "$error\n${outcome.message}")
            }
        }
    }
}
