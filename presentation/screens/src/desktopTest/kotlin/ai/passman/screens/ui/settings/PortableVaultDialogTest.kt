package ai.passman.screens.ui.settings

import ai.passman.design.settings.SettingsContent
import ai.passman.design.util.recoveryFilesAreAppPrivate
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.PortableVaultRecoveryFormat
import ai.passman.domain.settings.model.PortableVaultStatus
import ai.passman.domain.settings.model.ThemeMode
import ai.passman.domain.user.models.BiometricUnlockState
import ai.passman.screens.ui.assertFullyInside
import ai.passman.screens.ui.runWindowTest
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.painter.ColorPainter
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.click
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performMouseInput
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.v2.runComposeUiTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

@OptIn(ExperimentalTestApi::class)
class PortableVaultDialogTest {
    @Test
    fun `private files trigger a warning that the phrase alone recovers nothing`() = runComposeUiTest {
        showDialog(PortableVaultRecoveryFormat.Bip39English24, filesAreAppPrivate = true)

        onNodeWithText("$WARNING_START phrase alone recovers nothing.").assertIsDisplayed()
    }

    @Test
    fun `the warning calls a legacy recovery secret a password`() = runComposeUiTest {
        showDialog(PortableVaultRecoveryFormat.LegacyBase64Url, filesAreAppPrivate = true)

        onNodeWithText("$WARNING_START password alone recovers nothing.").assertIsDisplayed()
        onNodeWithText("Use this password to open the P12 file.", substring = true).assertIsDisplayed()
    }

    @Test
    fun `the warning is absent when recovery files are not private`() = runComposeUiTest {
        showDialog(PortableVaultRecoveryFormat.Bip39English24, filesAreAppPrivate = false)

        onNodeWithText(WARNING_START, substring = true).assertDoesNotExist()
    }

    @Test
    fun `desktop recovery files are not app private`() {
        assertFalse(recoveryFilesAreAppPrivate)
    }

    @Test
    fun `done dismisses recovery without scrolling past long paths at 320x360`() = checkDismissal(320, 360)

    @Test
    fun `done dismisses recovery without scrolling past long paths at 800x400`() = checkDismissal(800, 400)

    private fun checkDismissal(width: Int, height: Int) = runWindowTest(width, height) { window ->
        showDialog(PortableVaultRecoveryFormat.LegacyBase64Url, filesAreAppPrivate = true, profile = longProfile)

        val done = onNodeWithText("Done")
        done.fetchSemanticsNode().assertFullyInside(window)
        done.performClick()
        onNode(isDialog()).assertDoesNotExist()
    }

    @Test
    fun `recovery actions and the last path scroll between the fixed title and done at 320x360`() =
        checkRecoveryScrolling(320, 360)

    @Test
    fun `recovery actions and the last path scroll between the fixed title and done at 800x400`() =
        checkRecoveryScrolling(800, 400)

    private fun checkRecoveryScrolling(width: Int, height: Int) =
        runWindowTest(width, height) { window ->
            showDialog(PortableVaultRecoveryFormat.LegacyBase64Url, filesAreAppPrivate = true, profile = longProfile)
            val title = onNode(hasText("Portable Vault Recovery") and hasAnyAncestor(isDialog()))
            val done = onNodeWithText("Done")
            val titleBounds = title.getUnclippedBoundsInRoot()
            val doneBounds = done.getUnclippedBoundsInRoot()

            for (text in listOf("Copy recovery password", "Upgrade to 24-word phrase", "Vault: $longProfile/vault")) {
                val item = onNodeWithText(text).performScrollTo().assertIsDisplayed()
                item.fetchSemanticsNode().assertFullyInside(window)
                assertEquals(titleBounds, title.getUnclippedBoundsInRoot())
                assertEquals(doneBounds, done.getUnclippedBoundsInRoot())
                title.fetchSemanticsNode().assertFullyInside(window)
                done.fetchSemanticsNode().assertFullyInside(window)
            }
        }

    @Test
    fun `recovery fits without scrolling at 800x800`() = runWindowTest(800, 800) { window ->
        showDialog(PortableVaultRecoveryFormat.LegacyBase64Url, filesAreAppPrivate = true)

        val contents = listOf(
            "Portable Vault Recovery",
            "test-secret",
            "$WARNING_START password alone recovers nothing.",
            "Copy recovery password",
            "Upgrade to 24-word phrase",
            "P12: profile/recovery.p12",
            "Certificate: profile/certificate.pem",
            "Vault: profile/vault",
            "Done",
        )
        for (text in contents) {
            onNode(hasText(text) and hasAnyAncestor(isDialog())).fetchSemanticsNode().assertFullyInside(window)
        }
    }

    @Test
    fun `a ready phrase opens the current file but older backups still need their P12`() = runComposeUiTest {
        showDialog(PortableVaultRecoveryFormat.Bip39English24, false, status = PortableVaultStatus.Ready)
        onNodeWithText("Phrase and vault file are enough", substring = true).assertIsDisplayed()
        onNodeWithText("Anyone with both can open your vault.", substring = true).assertIsDisplayed()
        onNodeWithText(
            "Make a new backup of the vault file. Backups made before this version still need their P12 file.",
            substring = true,
        ).performScrollTo().assertIsDisplayed()
        onNodeWithText("Vault: profile/vault").performScrollTo().assertIsDisplayed()
        onNodeWithText("P12:", substring = true).assertDoesNotExist()
        onNodeWithText("P12 for older backups only", substring = true).assertDoesNotExist()
        onNodeWithText("Certificate:", substring = true).assertDoesNotExist()
    }

    @Test
    fun `private files keep the older backup warning without asking for an inaccessible backup`() = runComposeUiTest {
        showDialog(PortableVaultRecoveryFormat.Bip39English24, true, status = PortableVaultStatus.Ready)
        onNodeWithText("Make a new backup of the vault file.", substring = true).assertDoesNotExist()
        onNodeWithText(
            "Backups made before this version still need their P12 file.",
            substring = true,
        ).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun `a ready vault shows an existing P12 for older backups only`() = runComposeUiTest {
        showDialog(PortableVaultRecoveryFormat.Bip39English24, false, status = PortableVaultStatus.Ready, hasP12 = true)
        onNodeWithText("P12 for older backups only: profile/recovery.p12").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun `a pending upgrade shows the previous password separately and offers to finish`() = runComposeUiTest {
        var requests = 0
        showDialog(
            PortableVaultRecoveryFormat.Bip39English24, false, status = PortableVaultStatus.UpgradePending,
            previous = "old-secret", hasP12 = true, onUpgrade = { requests++ },
        )
        onNodeWithText("Not finished yet. The vault file still opens only with your previous recovery password").assertIsDisplayed()
        onNodeWithText(
            "Previous recovery password for backups made before the upgrade. " +
                "Backups made before this version also need their P12 file.",
        ).performScrollTo().assertIsDisplayed()
        onNodeWithText("P12 for older backups only: profile/recovery.p12").performScrollTo().assertIsDisplayed()
        onNodeWithText("old-secret").performScrollTo().assertIsDisplayed()
        onNodeWithText("Finish upgrade").performScrollTo().performClick()
        runOnIdle { assertEquals(1, requests) }
    }

    @Test
    fun `a restored vault points to the previous password for its P12`() = runComposeUiTest {
        var copies = 0
        showDialog(
            PortableVaultRecoveryFormat.Bip39English24, false, previous = "old-secret",
            onCopyPrevious = { copies++ },
        )
        onNodeWithText("Use your previous recovery password to open the P12 file.", substring = true).assertIsDisplayed()
        onNodeWithText("Copy previous recovery password").performScrollTo().performClick()
        runOnIdle { assertEquals(1, copies) }
        onNodeWithText("P12: profile/recovery.p12").performScrollTo().assertIsDisplayed()
        onNodeWithText("Vault: profile/vault").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun `an import directs the user to the list`() = runComposeUiTest {
        showDialog(PortableVaultRecoveryFormat.LegacyBase64Url, false, status = PortableVaultStatus.NotConverted)
        onNodeWithText("Open your password list first").assertIsDisplayed()
        onNodeWithText("Upgrade to 24-word phrase").assertDoesNotExist()
    }

    @Test
    fun `a damaged vault still shows the phrase for backups`() = runComposeUiTest {
        showDialog(PortableVaultRecoveryFormat.Bip39English24, false, status = PortableVaultStatus.Unreadable)
        onNodeWithText("The vault on this device cannot be opened. This phrase opens backups made with it").assertIsDisplayed()
        onNodeWithText("Phrase and vault file are enough", substring = true).assertDoesNotExist()
    }

    @Test
    fun `the same outside click closes recovery when no phrase is proposed`() = runComposeUiTest {
        showDialog(PortableVaultRecoveryFormat.LegacyBase64Url, false)
        onNode(isDialog()).performMouseInput { click(Offset(5f, 5f)) }
        onNode(isDialog()).assertDoesNotExist()
    }

    @Test
    fun `a new phrase warns about leaving and ignores outside clicks but Cancel still closes it`() = runComposeUiTest {
        showDialog(PortableVaultRecoveryFormat.LegacyBase64Url, false, proposed = "proposed phrase")
        onNodeWithText(
            "This phrase works only after you confirm it. If you leave, a new phrase is made and this one will never work.",
        ).performScrollTo().assertIsDisplayed()
        onNode(isDialog()).performMouseInput { click(Offset(5f, 5f)) }
        onNodeWithText("Cancel").performClick()
        onNode(isDialog()).assertDoesNotExist()
    }

    @Test
    fun `finishing an upgrade does not call the saved phrase disposable`() = runComposeUiTest {
        showDialog(PortableVaultRecoveryFormat.Bip39English24, false, proposed = "saved phrase", isNew = false)
        onNodeWithText("This is the phrase you saved earlier. Confirm it to finish the upgrade.").assertIsDisplayed()
        onNodeWithText("this one will never work", substring = true).assertDoesNotExist()
    }

    @Test
    fun `the saved phrase confirmation is separate from requesting an upgrade`() = runComposeUiTest {
        var copies = 0
        var commits = 0
        showDialog(
            PortableVaultRecoveryFormat.LegacyBase64Url, false,
            proposed = "proposed phrase", onCopy = { copies++ }, onConfirm = { commits++ },
        )
        onNodeWithText("test-secret").assertDoesNotExist()
        onNodeWithText("Copy recovery password").assertDoesNotExist()
        onNodeWithText("Cancel").assertIsDisplayed()
        onNodeWithText("Copy recovery phrase").performScrollTo().performClick()
        runOnIdle {
            assertEquals(1, copies)
            assertEquals(0, commits)
        }
        onNodeWithText("I have saved this phrase").performScrollTo().performClick()
        runOnIdle { assertEquals(1, commits) }
    }

    private val longProfile = "directory/".repeat(19) + "profile"

    private fun ComposeUiTest.showDialog(
        format: PortableVaultRecoveryFormat,
        filesAreAppPrivate: Boolean,
        profile: String = "profile",
        status: PortableVaultStatus = PortableVaultStatus.NeedsP12,
        previous: String? = null,
        proposed: String? = null,
        hasP12: Boolean = status == PortableVaultStatus.NeedsP12,
        isNew: Boolean = true,
        onCopyPrevious: () -> Unit = {},
        onUpgrade: () -> Unit = {},
        onCopy: () -> Unit = {},
        onConfirm: () -> Unit = {},
    ) {
        val icon = ColorPainter(Color.Transparent)
        val visible = mutableStateOf(true)
        val access = PortableVaultAccess(
            profileDirectory = profile,
            pkcs12Path = if (hasP12) "$profile/recovery.p12" else null,
            certificatePath = if (status == PortableVaultStatus.NeedsP12) "$profile/certificate.pem" else null,
            vaultPath = "$profile/vault",
            recoveryPassword = "test-secret",
            recoveryFormat = format,
            status = status,
            previousRecoveryPassword = previous,
        )
        setContent {
            SettingsContent(
                changePassIcon = icon,
                transferIcon = icon,
                manageDevicesIcon = icon,
                syncActivityIcon = icon,
                replacedBySyncIcon = icon,
                privacyIcon = icon,
                clipboardIcon = icon,
                biometricIcon = icon,
                themeIcon = icon,
                oldPassword = "",
                newPassword = "",
                confirmNewPassword = "",
                changePasswordDialogVisible = false,
                isChangingPassword = false,
                changePasswordError = null,
                clipboardExpiryEnabled = true,
                clipboardExpirySeconds = 30,
                biometricUnlock = BiometricUnlockState.Unsupported,
                biometricPasswordDialogVisible = false,
                biometricPassword = "",
                isEnrollingBiometric = false,
                biometricUnlockError = null,
                themeMode = ThemeMode.System,
                appVersion = "",
                onOldPassUpdated = {},
                onNewPassUpdated = {},
                onConfirmNewPassUpdated = {},
                onChangePasswordDialogOpened = {},
                onChangePasswordDialogDismissed = {},
                onChangePasswordClicked = {},
                onTransferClick = {},
                onManageDevicesClick = {},
                onSyncActivityClick = {},
                onReplacedBySyncClick = {},
                onPrivacyPolicyClick = {},
                onClipboardExpiryToggled = {},
                onBiometricUnlockToggled = {},
                onBiometricPasswordChanged = {},
                onBiometricDialogDismissed = {},
                onBiometricEnrollConfirmed = {},
                onThemeModeSelected = {},
                portableVaultAccess = if (proposed == null) access else null,
                portableVaultDialogVisible = visible.value,
                onPortableVaultAccessClick = {},
                onPortableVaultDialogDismissed = { visible.value = false },
                onPortableVaultRecoveryCopyClicked = onCopy,
                onPreviousRecoveryPasswordCopyClicked = onCopyPrevious,
                isNewRecoveryPhrase = isNew,
                onPortableVaultRecoveryUpgradeClicked = onUpgrade,
                proposedRecoveryPhrase = proposed,
                onPortableVaultRecoveryUpgradeConfirmed = onConfirm,
                isUpgradingRecovery = false,
                recoveryUpgradeError = null,
                filesAreAppPrivate = filesAreAppPrivate,
            )
        }
        onNodeWithText(proposed ?: access.recoveryPassword).assertIsDisplayed()
        onNodeWithText("You no longer need a P12 file", substring = true).assertDoesNotExist()
    }
}

private const val WARNING_START =
    "On Android, the files listed below are private to Passman and are not backed up. " +
        "If this phone is lost or reset, or Passman is uninstalled, they are gone and this"
