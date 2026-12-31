package ai.passman.design.settings

import ai.passman.design.util.formatDate
import ai.passman.domain.settings.model.OlderVaultCopy
import ai.passman.domain.settings.model.OlderVaultCopyStatus
import ai.passman.domain.settings.model.OlderVaultFormat
import ai.passman.domain.settings.model.PortableVaultStatus
import ai.passman.domain.settings.model.ThemeMode
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.PortableVaultRecoveryFormat
import ai.passman.domain.user.models.BiometricAvailability
import ai.passman.domain.user.models.BiometricUnlockState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import ai.passman.design.core.PasswordVisibilityToggle
import ai.passman.design.core.button.PassmanPrimaryButton
import ai.passman.design.core.formKeyboardNavigation
import ai.passman.design.util.recoveryFilesAreAppPrivate
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.TextField
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

@Composable
fun SettingsContent(
    changePassIcon: Painter,
    transferIcon: Painter,
    manageDevicesIcon: Painter,
    syncActivityIcon: Painter,
    replacedBySyncIcon: Painter,
    privacyIcon: Painter,
    clipboardIcon: Painter,
    biometricIcon: Painter,
    themeIcon: Painter,
    oldPassword: String,
    newPassword: String,
    confirmNewPassword: String,
    changePasswordDialogVisible: Boolean,
    isChangingPassword: Boolean,
    changePasswordError: String?,
    clipboardExpiryEnabled: Boolean,
    clipboardExpirySeconds: Long,
    biometricUnlock: BiometricUnlockState,
    biometricPasswordDialogVisible: Boolean,
    biometricPassword: String,
    isEnrollingBiometric: Boolean,
    biometricUnlockError: String?,
    themeMode: ThemeMode,
    appVersion: String,
    onOldPassUpdated: (String) -> Unit,
    onNewPassUpdated: (String) -> Unit,
    onConfirmNewPassUpdated: (String) -> Unit,
    onChangePasswordDialogOpened: () -> Unit,
    onChangePasswordDialogDismissed: () -> Unit,
    onChangePasswordClicked: () -> Unit,
    onTransferClick: () -> Unit,
    onManageDevicesClick: () -> Unit,
    onSyncActivityClick: () -> Unit,
    onReplacedBySyncClick: () -> Unit,
    onPrivacyPolicyClick: () -> Unit,
    onClipboardExpiryToggled: (Boolean) -> Unit,
    onBiometricUnlockToggled: (Boolean) -> Unit,
    onBiometricPasswordChanged: (String) -> Unit,
    onBiometricDialogDismissed: () -> Unit,
    onBiometricEnrollConfirmed: () -> Unit,
    onThemeModeSelected: (ThemeMode) -> Unit,
    portableVaultAccess: PortableVaultAccess?,
    portableVaultDialogVisible: Boolean,
    onPortableVaultAccessClick: () -> Unit,
    onPortableVaultDialogDismissed: () -> Unit,
    onPortableVaultRecoveryCopyClicked: () -> Unit,
    onPreviousRecoveryPasswordCopyClicked: () -> Unit,
    isNewRecoveryPhrase: Boolean,
    onPortableVaultRecoveryUpgradeClicked: () -> Unit,
    proposedRecoveryPhrase: String?,
    onPortableVaultRecoveryUpgradeConfirmed: () -> Unit,
    isUpgradingRecovery: Boolean,
    recoveryUpgradeError: String?,
    filesAreAppPrivate: Boolean = recoveryFilesAreAppPrivate,
    olderVaultCopies: List<OlderVaultCopy>? = null,
    removingOlderVaultCopies: Boolean = false,
    olderVaultCopiesError: String? = null,
    onOlderVaultCopiesClick: () -> Unit = {},
    onOlderVaultCopiesConfirmed: (Set<String>) -> Unit = {},
) {
    Column(
        modifier = Modifier
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
    ) {
        SettingsTextWithDialog(
            name = "Change User Password",
            oldPassword = oldPassword,
            newPassword = newPassword,
            confirmNewPassword = confirmNewPassword,
            isDialogShown = changePasswordDialogVisible,
            isChangingPassword = isChangingPassword,
            errorMessage = changePasswordError,
            onOldPassUpdated = onOldPassUpdated,
            onNewPassUpdated = onNewPassUpdated,
            onConfirmNewPassUpdated = onConfirmNewPassUpdated,
            onOpen = onChangePasswordDialogOpened,
            onDismiss = onChangePasswordDialogDismissed,
            onSave = {
                onChangePasswordClicked()
            },
            icon = changePassIcon,
        )

        SettingsText(
            icon = transferIcon,
            name = "Transfer Passwords",
            onClick = onTransferClick,
        )

        SettingsText(
            icon = changePassIcon,
            name = "Portable Vault Recovery",
            onClick = onPortableVaultAccessClick,
        )

        SettingsText(
            icon = changePassIcon,
            name = "Remove older vault copies",
            onClick = onOlderVaultCopiesClick,
        )

        SettingsText(
            icon = manageDevicesIcon,
            name = "Manage Paired Devices",
            onClick = onManageDevicesClick,
        )

        SettingsText(
            icon = syncActivityIcon,
            name = "Sync Activity",
            onClick = onSyncActivityClick,
        )

        SettingsText(
            icon = replacedBySyncIcon,
            name = "Replaced Versions",
            onClick = onReplacedBySyncClick,
        )

        SettingsText(
            icon = privacyIcon,
            name = "Privacy Policy",
            onClick = onPrivacyPolicyClick,
        )

        SettingsSwitch(
            icon = clipboardIcon,
            name = "Clear Copied Passwords",
            summary = "Takes a copied password back off the clipboard after $clipboardExpirySeconds seconds. " +
                "Anything you copy afterwards is left alone.",
            checked = clipboardExpiryEnabled,
            onCheckedChange = onClipboardExpiryToggled,
        )

        // Hidden outright on hardware that has no sensor — see BiometricUnlockState.offerable. Every
        // other state leaves the row up, because every other state is something the user can fix.
        if (biometricUnlock.offerable) {
            SettingsSwitch(
                icon = biometricIcon,
                name = "Biometric unlock",
                summary = biometricUnlockSummary(biometricUnlock),
                checked = biometricUnlock.enrolled,
                onCheckedChange = onBiometricUnlockToggled,
            )
        }

        SettingsSegmented(
            icon = themeIcon,
            name = "Theme",
            summary = "Choose whether Passman follows your device or stays light or dark.",
            selectedMode = themeMode,
            onModeSelected = onThemeModeSelected,
            // Last row: no trailing divider. Move this flag if a row is ever appended below. The
            // build line under it is not a row — it takes no divider and is not tappable.
            showDivider = false,
        )

        AppVersionLabel(appVersion)

        if (biometricPasswordDialogVisible) {
            Dialog(
                onDismissRequest = { if (!isEnrollingBiometric) onBiometricDialogDismissed() },
                properties = DialogProperties(
                    dismissOnBackPress = !isEnrollingBiometric,
                    dismissOnClickOutside = !isEnrollingBiometric,
                ),
            ) {
                BiometricEnrolDialog(
                    password = biometricPassword,
                    isEnrolling = isEnrollingBiometric,
                    errorMessage = biometricUnlockError,
                    onPasswordChanged = onBiometricPasswordChanged,
                    onConfirm = onBiometricEnrollConfirmed,
                )
            }
        }

        if (olderVaultCopies != null) {
            OlderVaultCopiesDialog(
                files = olderVaultCopies,
                busy = removingOlderVaultCopies,
                error = olderVaultCopiesError,
                onConfirm = onOlderVaultCopiesConfirmed,
                onDismiss = onPortableVaultDialogDismissed,
            )
        }

        if (portableVaultDialogVisible) {
            PortableVaultAccessDialog(
                access = portableVaultAccess,
                filesAreAppPrivate = filesAreAppPrivate,
                onDismiss = onPortableVaultDialogDismissed,
                onCopy = onPortableVaultRecoveryCopyClicked,
                onCopyPrevious = onPreviousRecoveryPasswordCopyClicked,
                isNewPhrase = isNewRecoveryPhrase,
                onUpgrade = onPortableVaultRecoveryUpgradeClicked,
                proposedPhrase = proposedRecoveryPhrase,
                onConfirm = onPortableVaultRecoveryUpgradeConfirmed,
                busy = isUpgradingRecovery,
                error = recoveryUpgradeError,
            )
        }
    }
}

/**
 * The build identity, centred under the last setting.
 *
 * It rides at the end of the same scrolling column rather than being pinned to the window, because
 * the settings list is already taller than every screen it renders on — a pinned line would sit on
 * top of the rows instead of after them.
 *
 * Blank while the read is in flight, and blank means nothing is drawn: no reserved gap that shifts
 * the list a frame later.
 */
@Composable
private fun AppVersionLabel(appVersion: String) {
    if (appVersion.isBlank()) return

    Text(
        text = appVersion,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 8.dp, bottom = 24.dp),
    )
}

/**
 * What the row says under its title, which is the only place the user learns *why* the switch is
 * refusing them. "Off" and "off because you deleted your fingerprints" look identical otherwise.
 */
private fun biometricUnlockSummary(state: BiometricUnlockState): String = when {
    state.availability == BiometricAvailability.NotEnrolled ->
        "Register a fingerprint or face on this device to use it here."
    state.availability != BiometricAvailability.Available ->
        "Your biometric sensor is unavailable right now."
    state.enrolled ->
        "Your master password is sealed in this device's hardware and released by your biometric. " +
            "Changing your master password, or the biometrics registered on this device, turns it back off."
    else ->
        "Unlock without typing your master password. You will be asked for it once, to seal a copy " +
            "in this device's hardware."
}

/**
 * A single password field. It is asking for the master password again on a screen that is already
 * inside an unlocked session, which looks redundant and is not: this is the one action that makes a
 * *second* copy of that password, so it happens only at a moment the user has proved they know it.
 *
 * Blocks on [isEnrolling] exactly like the change-password dialog, and for the same reason — the
 * system prompt is up, and walking away from this screen kills the ViewModel running it.
 */
@Composable
private fun BiometricEnrolDialog(
    password: String,
    isEnrolling: Boolean,
    errorMessage: String?,
    onPasswordChanged: (String) -> Unit,
    onConfirm: () -> Unit,
) {
    var passwordVisible by remember { mutableStateOf(false) }

    Surface(
        color = MaterialTheme.colorScheme.primary,
        contentColor = MaterialTheme.colorScheme.onPrimary,
        // Composed inside the Dialog content lambda so it captures the DIALOG's focus manager.
        modifier = Modifier.formKeyboardNavigation(
            onSubmit = {
                if (!isEnrolling) {
                    onConfirm()
                    true
                } else {
                    false
                }
            },
        ),
    ) {
        Column(
            modifier = Modifier
                .wrapContentHeight()
                .fillMaxWidth()
                .padding(16.dp),
        ) {
            Text("Turn on biometric unlock")
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Confirm your master password. It is sealed under a key this device's " +
                    "hardware will only release after your biometric matches.",
                style = MaterialTheme.typography.bodySmall,
            )
            Spacer(modifier = Modifier.height(8.dp))
            TextField(
                password,
                enabled = !isEnrolling,
                label = { Text("Master password", color = MaterialTheme.colorScheme.onSurface) },
                singleLine = true,
                visualTransformation = if (passwordVisible) {
                    VisualTransformation.None
                } else {
                    PasswordVisualTransformation()
                },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                trailingIcon = {
                    PasswordVisibilityToggle(
                        visible = passwordVisible,
                        onToggle = { passwordVisible = !passwordVisible },
                        contentDescription = "Toggle master password visibility",
                    )
                },
                onValueChange = onPasswordChanged,
            )

            if (errorMessage != null && !isEnrolling) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = errorMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }

            Row {
                Spacer(modifier = Modifier.weight(1f))
                PassmanPrimaryButton(
                    enabled = !isEnrolling,
                    onClick = onConfirm,
                ) {
                    if (isEnrolling) {
                        CircularProgressIndicator(
                            modifier = Modifier.padding(end = 8.dp),
                            color = MaterialTheme.colorScheme.onSurface,
                            strokeWidth = 2.dp,
                        )
                    }
                    Text("Turn on", fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@Composable
private fun OlderVaultCopiesDialog(
    files: List<OlderVaultCopy>,
    busy: Boolean,
    error: String?,
    onConfirm: (Set<String>) -> Unit,
    onDismiss: () -> Unit,
) {
    var chosen by remember(files) { mutableStateOf(emptySet<String>()) }
    val marked = files.filter { it.isMarkedForRemoval(chosen) }
    val canChoose = files.any { it.status == OlderVaultCopyStatus.HasOwnEntries }
    val ready = marked.isNotEmpty()
    val extras = marked.sumOf { it.extraEntryCount?.toLong() ?: 0L }
    Dialog(onDismissRequest = { if (!busy) onDismiss() }) {
        Surface(shape = MaterialTheme.shapes.large) {
            Column(Modifier.padding(24.dp)) {
                Text("Older vault copies", style = MaterialTheme.typography.titleLarge)
                Spacer(Modifier.height(12.dp))
                if (busy) {
                    CircularProgressIndicator(modifier = Modifier.size(24.dp))
                    Text("Removing copies…")
                } else {
                    Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
                        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                        if (files.isEmpty()) Text("No older vault copies found.")
                        if (ready || canChoose) {
                            Text("Only files marked for removal will be deleted. This cannot be undone.")
                            Spacer(Modifier.height(8.dp))
                        }
                        Text("Your current vault and .bak stay in place. Saving an entry normally replaces .bak.")
                        Text("Copies in backups are not affected.")
                        for (file in files) {
                            Spacer(Modifier.height(12.dp))
                            Text(file.name, style = MaterialTheme.typography.bodyMedium)
                            Text(file.format.label(), style = MaterialTheme.typography.bodySmall)
                            val date = formatDate(file.modifiedAtMs ?: 0L, absent = "Date unavailable")
                            val count = file.entryCount
                            val entries = when (count) {
                                null -> "Entry count unavailable"
                                1 -> "1 entry"
                                else -> "$count entries"
                            }
                            Text("$date · $entries", style = MaterialTheme.typography.bodySmall)
                            val selected = file.name in chosen
                            val status = if (file.status == OlderVaultCopyStatus.HasOwnEntries && selected) {
                                OlderVaultCopyStatus.Ready
                            } else file.status
                            val extra = file.extraEntryCount ?: 0
                            val compared = status == OlderVaultCopyStatus.Ready ||
                                status == OlderVaultCopyStatus.HasOwnEntries || status == OlderVaultCopyStatus.Kept
                            val detail = if (extra > 0 && compared) {
                                val label = if (extra == 1) "1 entry or version" else "$extra entries or versions"
                                ", has $label that your current vault does not have"
                            } else ""
                            Text(status.label() + detail, fontWeight = FontWeight.Bold)
                            if (file.status == OlderVaultCopyStatus.HasOwnEntries) {
                                Row(
                                    modifier = Modifier.toggleable(
                                        value = selected,
                                        role = Role.Checkbox,
                                        onValueChange = { checked ->
                                            chosen = if (checked) chosen + file.name else chosen - file.name
                                        },
                                    ),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Checkbox(checked = selected, onCheckedChange = null)
                                    Text("Remove ${file.name}")
                                }
                            }
                        }
                        if (ready) {
                            Spacer(Modifier.height(16.dp))
                            val fileCount = if (marked.size == 1) "1 file" else "${marked.size} files"
                            val entryCount = if (extras == 1L) "1 entry" else "$extras entries"
                            val label = if (extras == 0L) {
                                "Remove $fileCount"
                            } else {
                                "Remove $fileCount and lose up to $entryCount for good"
                            }
                            PassmanPrimaryButton(onClick = { onConfirm(chosen) }) {
                                Text(label, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                            }
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                    PassmanPrimaryButton(
                        text = if (ready) "Cancel" else "Done",
                        onClick = onDismiss,
                        modifier = Modifier.align(Alignment.End),
                    )
                }
            }
        }
    }
}

private fun OlderVaultFormat.label() = when (this) {
    OlderVaultFormat.Current -> "Portable vault with a recovery password or phrase"
    OlderVaultFormat.PortableRsa -> "Portable vault with a P12 file"
    OlderVaultFormat.Rsa -> "Older RSA vault"
    OlderVaultFormat.SuiteFive -> "Vault protected by your master password"
    OlderVaultFormat.Unknown -> "Unknown format"
}

private fun OlderVaultCopyStatus.label() = when (this) {
    OlderVaultCopyStatus.Ready -> "Marked for removal"
    OlderVaultCopyStatus.HasOwnEntries -> "Kept"
    OlderVaultCopyStatus.Unreadable ->
        "Kept, could not be opened. It may be damaged, belong to another account, or its key file is missing."
    OlderVaultCopyStatus.Unsafe -> "Kept, could not safely read this file"
    OlderVaultCopyStatus.UnrecognizedName -> "Kept, could not verify the file name"
    OlderVaultCopyStatus.InvalidContents -> "Kept, could not read the password list"
    OlderVaultCopyStatus.Changed -> "Kept, the copy or your current password list changed"
    OlderVaultCopyStatus.VaultChanged -> "Kept, the vault or recovery details changed"
    OlderVaultCopyStatus.Failed -> "Could not safely remove this file"
    OlderVaultCopyStatus.Kept -> "Kept"
    OlderVaultCopyStatus.Removed -> "Removed"
}

@Composable
private fun PortableVaultAccessDialog(
    access: PortableVaultAccess?,
    filesAreAppPrivate: Boolean,
    onDismiss: () -> Unit,
    onCopy: () -> Unit,
    onCopyPrevious: () -> Unit,
    onUpgrade: () -> Unit,
    proposedPhrase: String?,
    isNewPhrase: Boolean,
    onConfirm: () -> Unit,
    busy: Boolean,
    error: String?,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(dismissOnClickOutside = proposedPhrase == null, dismissOnBackPress = true),
    ) {
        Surface(shape = MaterialTheme.shapes.large) {
            Column(modifier = Modifier.padding(24.dp)) {
                Text("Portable Vault Recovery", style = MaterialTheme.typography.titleLarge)
                Spacer(Modifier.height(12.dp))
                when {
                    busy -> {
                        CircularProgressIndicator(modifier = Modifier.size(24.dp))
                        Spacer(Modifier.height(8.dp))
                        Text("Updating recovery details…")
                    }
                    proposedPhrase != null -> {
                        Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
                            if (isNewPhrase) {
                                Text("Save this 24-word phrase outside Passman.")
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    "This phrase works only after you confirm it. " +
                                        "If you leave, a new phrase is made and this one will never work.",
                                    fontWeight = FontWeight.Bold,
                                )
                            } else {
                                Text("This is the phrase you saved earlier. Confirm it to finish the upgrade.")
                            }
                            Spacer(Modifier.height(12.dp))
                            Text(proposedPhrase, style = MaterialTheme.typography.bodyMedium)
                            Spacer(Modifier.height(12.dp))
                            Text(
                                "Anyone with the phrase and vault file can open your vault. Keep them separate.",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            Spacer(Modifier.height(12.dp))
                            PassmanPrimaryButton(text = "Copy recovery phrase", onClick = onCopy)
                            Spacer(Modifier.height(12.dp))
                            PassmanPrimaryButton(text = "I have saved this phrase", onClick = onConfirm)
                        }
                    }
                    access != null -> {
                        Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
                            RecoveryDetails(access, filesAreAppPrivate, error, onCopy, onCopyPrevious, onUpgrade)
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                PassmanPrimaryButton(
                    text = if (proposedPhrase != null) "Cancel" else "Done",
                    onClick = onDismiss,
                    modifier = Modifier.align(Alignment.End),
                )
            }
        }
    }
}

@Composable
private fun RecoveryDetails(
    access: PortableVaultAccess,
    filesAreAppPrivate: Boolean,
    error: String?,
    onCopy: () -> Unit,
    onCopyPrevious: () -> Unit,
    onUpgrade: () -> Unit,
) {
    val legacy = access.recoveryFormat == PortableVaultRecoveryFormat.LegacyBase64Url
    val secret = if (legacy) "password" else "phrase"
    val small = MaterialTheme.typography.bodySmall
    Text(if (legacy) "Recovery password" else "24-word recovery phrase", fontWeight = FontWeight.Bold)
    Spacer(Modifier.height(4.dp))
    Text(access.recoveryPassword, style = MaterialTheme.typography.bodyMedium)
    Spacer(Modifier.height(8.dp))
    val guidance = when (access.status) {
        PortableVaultStatus.Ready -> {
            val label = if (legacy) "Recovery password" else "Phrase"
            val backup = if (filesAreAppPrivate) "" else "Make a new backup of the vault file. "
            "$label and vault file are enough. Anyone with both can open your vault. " +
                "${backup}Backups made before this version still need their P12 file. " +
                "Save your $secret separately, outside Passman."
        }
        PortableVaultStatus.UpgradePending ->
            "Not finished yet. The vault file still opens only with your previous recovery password"
        PortableVaultStatus.NeedsP12 -> {
            val which = if (access.previousRecoveryPassword != null) "your previous recovery password" else "this $secret"
            "This vault also needs the P12 file. Use $which to open the P12 file."
        }
        PortableVaultStatus.NotConverted -> "Open your password list first"
        PortableVaultStatus.Unreadable ->
            "The vault on this device cannot be opened. This $secret opens backups made with it"
    }
    Text(guidance, style = small)
    if (filesAreAppPrivate) {
        Spacer(Modifier.height(8.dp))
        Text(
            "On Android, the files listed below are private to Passman and are not backed up. " +
                "If this phone is lost or reset, or Passman is uninstalled, they are gone and " +
                "this $secret alone recovers nothing.",
            style = small,
        )
    }
    Spacer(Modifier.height(12.dp))
    PassmanPrimaryButton(text = "Copy recovery $secret", onClick = onCopy)
    access.previousRecoveryPassword?.let { previous ->
        Spacer(Modifier.height(12.dp))
        Text(
            "Previous recovery password for backups made before the upgrade. " +
                "Backups made before this version also need their P12 file.",
            style = small,
            fontWeight = FontWeight.Bold,
        )
        Spacer(Modifier.height(4.dp))
        Text(previous, style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        PassmanPrimaryButton(onClick = onCopyPrevious) {
            Text("Copy previous recovery password", fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
        }
    }
    if (error != null) {
        Spacer(Modifier.height(8.dp))
        Text(error, color = MaterialTheme.colorScheme.error, style = small)
    }
    if (access.canUpgrade) {
        Spacer(Modifier.height(12.dp))
        if (legacy) {
            Text("We recommend a 24-word phrase. Keep your old password for older backups.", style = small)
            Spacer(Modifier.height(8.dp))
        }
        PassmanPrimaryButton(
            text = if (legacy) "Upgrade to 24-word phrase" else "Finish upgrade",
            onClick = onUpgrade,
        )
    }
    Spacer(Modifier.height(12.dp))
    if (access.status == PortableVaultStatus.NeedsP12) {
        access.pkcs12Path?.let { Text("P12: $it", style = small) }
        access.certificatePath?.let { Text("Certificate: $it", style = small) }
    } else if (access.status == PortableVaultStatus.Ready || access.status == PortableVaultStatus.UpgradePending) {
        access.pkcs12Path?.let { Text("P12 for older backups only: $it", style = small) }
    }
    Text("Vault: ${access.vaultPath}", style = small)
}

@Composable
fun SettingsSwitch(
    icon: Painter,
    name: String,
    summary: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    showDivider: Boolean = true,
) {
    Surface(
        color = Color.Transparent,
        modifier = Modifier
            .fillMaxWidth()
            .padding(16.dp),
    ) {
        Column {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Icon(
                    icon,
                    contentDescription = "icon",
                    modifier = Modifier.size(24.dp),
                )
                Spacer(modifier = Modifier.width(16.dp))
                Column(modifier = Modifier.weight(1f).padding(8.dp)) {
                    Text(
                        text = name,
                        style = MaterialTheme.typography.bodyLarge,
                        textAlign = TextAlign.Start,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = summary,
                        style = MaterialTheme.typography.bodySmall,
                        textAlign = TextAlign.Start,
                    )
                }
                Switch(
                    checked = checked,
                    onCheckedChange = onCheckedChange,
                )
            }
            if (showDivider) HorizontalDivider()
        }
    }
}

@Composable
fun SettingsSegmented(
    icon: Painter,
    name: String,
    summary: String,
    selectedMode: ThemeMode,
    onModeSelected: (ThemeMode) -> Unit,
    showDivider: Boolean = true,
) {
    val modes = listOf(ThemeMode.System, ThemeMode.Light, ThemeMode.Dark)

    Surface(
        color = Color.Transparent,
        modifier = Modifier
            .fillMaxWidth()
            .padding(16.dp),
    ) {
        Column {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    icon,
                    contentDescription = "icon",
                    modifier = Modifier.size(24.dp),
                )
                Spacer(modifier = Modifier.width(16.dp))
                Column(modifier = Modifier.weight(1f).padding(8.dp)) {
                    Text(
                        text = name,
                        style = MaterialTheme.typography.bodyLarge,
                        textAlign = TextAlign.Start,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = summary,
                        style = MaterialTheme.typography.bodySmall,
                        textAlign = TextAlign.Start,
                    )
                }
            }
            SingleChoiceSegmentedButtonRow(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 8.dp),
            ) {
                modes.forEachIndexed { index, mode ->
                    SegmentedButton(
                        selected = selectedMode == mode,
                        onClick = { onModeSelected(mode) },
                        shape = SegmentedButtonDefaults.itemShape(index = index, count = modes.size),
                        label = { Text(themeModeLabel(mode)) },
                    )
                }
            }
            if (showDivider) HorizontalDivider()
        }
    }
}

private fun themeModeLabel(mode: ThemeMode): String = when (mode) {
    ThemeMode.System -> "System"
    ThemeMode.Light -> "Light"
    ThemeMode.Dark -> "Dark"
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsText(
    icon: Painter,
    name: String,
    onClick: () -> Unit,
    showDivider: Boolean = true,
) {
    Surface(
        color = Color.Transparent,
        modifier = Modifier
            .fillMaxWidth()
            .padding(16.dp),
        onClick = onClick,
    ) {
        Column {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Icon(
                    icon,
                    contentDescription = "icon",
                    modifier = Modifier
                        .size(24.dp)
                )
                Spacer(modifier = Modifier.width(16.dp))
                Text(
                    modifier = Modifier.padding(8.dp),
                    text = name,
                    style = MaterialTheme.typography.bodyLarge,
                    textAlign = TextAlign.Start,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (showDivider) HorizontalDivider()
        }
    }
}

/**
 * [isDialogShown] is hoisted rather than remembered here because closing it is an outcome of the
 * change, not of the tap that dismissed it: while [isChangingPassword] is set the dialog refuses
 * every way out — the scrim, the back button and the save button all — because navigating away is
 * what kills the ViewModel running the change, and a master-password change that is cancelled
 * halfway is silently discarded.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsTextWithDialog(
    icon: Painter,
    name: String,
    oldPassword: String,
    newPassword: String,
    confirmNewPassword: String,
    isDialogShown: Boolean,
    isChangingPassword: Boolean,
    errorMessage: String?,
    onOldPassUpdated: (String) -> Unit,
    onNewPassUpdated: (String) -> Unit,
    onConfirmNewPassUpdated: (String) -> Unit,
    onOpen: () -> Unit,
    onDismiss: () -> Unit,
    onSave: () -> Unit,
    showDivider: Boolean = true,
) {
    // todo move dialog to app nav graph
    if (isDialogShown) {
        Dialog(
            onDismissRequest = {
                if (!isChangingPassword) onDismiss()
            },
            properties = DialogProperties(
                dismissOnBackPress = !isChangingPassword,
                dismissOnClickOutside = !isChangingPassword,
            ),
        ) {
            TextEditDialog(
                name = name,
                oldPassword = oldPassword,
                newPassword = newPassword,
                confirmNewPassword = confirmNewPassword,
                isChangingPassword = isChangingPassword,
                errorMessage = errorMessage,
                onOldPassUpdated = onOldPassUpdated,
                onNewPassUpdated = onNewPassUpdated,
                onConfirmNewPassUpdated = onConfirmNewPassUpdated,
                onSave = onSave,
            )
        }
    }

    Surface(
        color = Color.Transparent,
        modifier = Modifier
            .fillMaxWidth()
            .padding(16.dp),
        onClick = onOpen,
    ) {
        Column {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.Start
            ) {
                Icon(
                    icon,
                    contentDescription = "settings text icon",
                    modifier = Modifier.size(24.dp)
                )
                Spacer(modifier = Modifier.width(16.dp))
                Text(
                    modifier = Modifier.padding(8.dp),
                    text = name,
                    style = MaterialTheme.typography.bodyLarge,
                    textAlign = TextAlign.Start,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (showDivider) HorizontalDivider()
        }
    }
}

@Composable
private fun TextEditDialog(
    name: String,
    oldPassword: String,
    newPassword: String,
    confirmNewPassword: String,
    isChangingPassword: Boolean,
    errorMessage: String?,
    onOldPassUpdated: (String) -> Unit,
    onNewPassUpdated: (String) -> Unit,
    onConfirmNewPassUpdated: (String) -> Unit,
    onSave: () -> Unit,
) {
    var oldPasswordVisible by remember { mutableStateOf(false) }
    var newPasswordVisible by remember { mutableStateOf(false) }
    var confirmNewPasswordVisible by remember { mutableStateOf(false) }

    Surface(
        color = MaterialTheme.colorScheme.primary,
        contentColor = MaterialTheme.colorScheme.onPrimary,
        // The dialog is its own window with its own focus owner; this handler is composed here,
        // inside the Dialog content lambda, so it captures the DIALOG's focus manager — it must
        // never move to the Dialog call's parameters in the host composition. Gated like the
        // Next button.
        modifier = Modifier.formKeyboardNavigation(
            onSubmit = {
                if (!isChangingPassword) {
                    onSave()
                    true
                } else {
                    false
                }
            },
        ),
    ) {
        Column(
            modifier = Modifier
                .wrapContentHeight()
                .fillMaxWidth()
                .padding(16.dp)
        ) {
            Text(name)
            Spacer(modifier = Modifier.height(8.dp))
            TextField(
                oldPassword,
                enabled = !isChangingPassword,
                label = { Text("Old Password", color = MaterialTheme.colorScheme.onSurface) },
                singleLine = true,
                visualTransformation = if (oldPasswordVisible) {
                    VisualTransformation.None
                } else {
                    PasswordVisualTransformation()
                },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                trailingIcon = {
                    PasswordVisibilityToggle(
                        visible = oldPasswordVisible,
                        onToggle = { oldPasswordVisible = !oldPasswordVisible },
                        contentDescription = "Toggle old password visibility",
                    )
                },
                onValueChange = {
                onOldPassUpdated(it)
            })

            Spacer(modifier = Modifier.height(8.dp))

            TextField(
                newPassword,
                enabled = !isChangingPassword,
                label = { Text("New Password", color = MaterialTheme.colorScheme.onSurface) },
                singleLine = true,
                visualTransformation = if (newPasswordVisible) {
                    VisualTransformation.None
                } else {
                    PasswordVisualTransformation()
                },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                trailingIcon = {
                    PasswordVisibilityToggle(
                        visible = newPasswordVisible,
                        onToggle = { newPasswordVisible = !newPasswordVisible },
                        contentDescription = "Toggle new password visibility",
                    )
                },
                onValueChange = {
                onNewPassUpdated(it)
            })

            Spacer(modifier = Modifier.height(8.dp))

            TextField(
                confirmNewPassword,
                enabled = !isChangingPassword,
                label = { Text("Confirm New Password", color = MaterialTheme.colorScheme.onSurface) },
                singleLine = true,
                visualTransformation = if (confirmNewPasswordVisible) {
                    VisualTransformation.None
                } else {
                    PasswordVisualTransformation()
                },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                trailingIcon = {
                    PasswordVisibilityToggle(
                        visible = confirmNewPasswordVisible,
                        onToggle = { confirmNewPasswordVisible = !confirmNewPasswordVisible },
                        contentDescription = "Toggle confirm password visibility",
                    )
                },
                onValueChange = onConfirmNewPassUpdated,
            )

            if (isChangingPassword) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "Changing your master password. This takes a few seconds — please keep " +
                        "this screen open until it finishes.",
                    style = MaterialTheme.typography.bodySmall,
                )
            } else if (errorMessage != null) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = errorMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }

            Row {
                Spacer(modifier = Modifier.weight(1f))
                PassmanPrimaryButton(
                    enabled = !isChangingPassword,
                    // The dialog is dismissed by the outcome, never by the click: a change that
                    // fails has to stay on screen, and a change still running must not be walked
                    // away from.
                    onClick = onSave,
                ) {
                    if (isChangingPassword) {
                        CircularProgressIndicator(
                            modifier = Modifier.padding(end = 8.dp),
                            // The spinner only shows while the button is disabled, so it sits on
                            // the 12%-alpha disabled fill, not primary: onSurface, not onPrimary.
                            color = MaterialTheme.colorScheme.onSurface,
                            strokeWidth = 2.dp,
                        )
                    }
                    Text("Next", fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}
