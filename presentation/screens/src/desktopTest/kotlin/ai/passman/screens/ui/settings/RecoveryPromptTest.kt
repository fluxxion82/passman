package ai.passman.screens.ui.settings

import ai.passman.domain.settings.model.ClipboardExpiry
import ai.passman.domain.settings.model.ThemeMode
import ai.passman.domain.user.models.BiometricUnlockState
import ai.passman.viewmodel.settings.SettingsViewModel
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.remember
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.navigation.compose.rememberNavController
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.Test
import kotlinx.coroutines.flow.emptyFlow

@OptIn(ExperimentalTestApi::class)
class RecoveryPromptTest {
    @Test
    fun `the recovery prompt explains that both the phrase and recovery files are required`() = runComposeUiTest {
        openRecoveryPrompt()

        onNodeWithText(
            "Enter your master password to show your recovery phrase. Anyone who has both the phrase " +
                "and your recovery files can open this vault on any device, so it is not shown without checking.",
        ).assertIsDisplayed()
    }

    @Test
    fun `the recovery prompt does not claim the phrase alone opens the vault`() = runComposeUiTest {
        openRecoveryPrompt()

        onNodeWithText("Anyone holding it can open this vault", substring = true).assertDoesNotExist()
    }

    private fun ComposeUiTest.openRecoveryPrompt() {
        val presenter = SettingsViewModel(
            changeUserPassword = mockk(),
            getClipboardExpiry = mockk { coEvery { this@mockk.invoke(Unit) } returns ClipboardExpiry.Default },
            setClipboardExpiry = mockk(),
            getThemeMode = mockk { coEvery { this@mockk.invoke(Unit) } returns ThemeMode.System },
            setThemeMode = mockk(),
            getBiometricUnlockState = mockk {
                coEvery { this@mockk.invoke(any()) } returns BiometricUnlockState.Unsupported
            },
            setBiometricUnlock = mockk(),
            getAppVersion = mockk { coEvery { this@mockk.invoke(Unit) } returns "" },
            verifyMasterPassword = mockk(),
            observeSessionLock = mockk { coEvery { this@mockk.invoke(Unit) } returns emptyFlow() },
            getPortableVaultAccess = mockk(),
        )
        setContent {
            SettingsScreen(
                navController = rememberNavController(),
                presenter = presenter,
                snackbarHostState = remember { SnackbarHostState() },
                onThemeModeChanged = {},
            )
        }

        onNodeWithText("Portable Vault Recovery").performClick()
        onNodeWithText("Confirm it's you").assertIsDisplayed()
    }
}
