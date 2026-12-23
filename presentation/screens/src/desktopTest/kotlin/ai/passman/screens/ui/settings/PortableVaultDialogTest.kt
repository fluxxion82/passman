package ai.passman.screens.ui.settings

import ai.passman.design.settings.SettingsContent
import ai.passman.design.util.recoveryFilesAreAppPrivate
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.PortableVaultRecoveryFormat
import ai.passman.domain.settings.model.ThemeMode
import ai.passman.domain.user.models.BiometricUnlockState
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.painter.ColorPainter
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.v2.runComposeUiTest
import kotlin.test.Test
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

    private fun ComposeUiTest.showDialog(format: PortableVaultRecoveryFormat, filesAreAppPrivate: Boolean) {
        val icon = ColorPainter(Color.Transparent)
        val access = PortableVaultAccess(
            profileDirectory = "profile",
            pkcs12Path = "profile/recovery.p12",
            certificatePath = "profile/certificate.pem",
            vaultPath = "profile/vault",
            recoveryPassword = "test-secret",
            recoveryFormat = format,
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
                portableVaultAccess = access,
                portableVaultDialogVisible = true,
                onPortableVaultAccessClick = {},
                onPortableVaultDialogDismissed = {},
                onPortableVaultRecoveryCopyClicked = {},
                onPortableVaultRecoveryUpgradeClicked = {},
                filesAreAppPrivate = filesAreAppPrivate,
            )
        }
        onNodeWithText(access.recoveryPassword).assertIsDisplayed()
    }
}

private const val WARNING_START =
    "On Android, the files listed below are private to Passman and are not backed up. " +
        "If this phone is lost or reset, or Passman is uninstalled, they are gone and this"
