package ai.passman.screens.ui.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.UpgradePortableVaultRecovery
import ai.passman.domain.settings.model.ClipboardExpiry
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.PortableVaultRecoveryFormat
import ai.passman.domain.settings.model.PortableVaultStatus
import ai.passman.domain.settings.model.PortableVaultUpgradeProposal
import ai.passman.domain.settings.model.ThemeMode
import ai.passman.domain.user.models.BiometricUnlockState
import ai.passman.viewmodel.settings.SettingsViewModel
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.navigation.compose.rememberNavController
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlinx.coroutines.flow.emptyFlow

@OptIn(ExperimentalTestApi::class)
class RecoveryPromptTest {
    @Test
    fun `the recovery prompt warns that the phrase and vault file are enough`() = runComposeUiTest {
        openRecoveryPrompt()

        onNodeWithText(
            "Enter your master password to see your recovery details. " +
                "Anyone with your phrase and vault file can open your vault.",
        ).assertIsDisplayed()
    }

    @Test
    fun `the recovery prompt does not claim the phrase alone opens the vault`() = runComposeUiTest {
        openRecoveryPrompt()

        onNodeWithText("Anyone holding it can open this vault", substring = true).assertDoesNotExist()
    }

    @Test
    fun `leaving Settings drops the proposed phrase without committing it`() = runComposeUiTest {
        val visible = mutableStateOf(true)
        val upgrade = mockk<UpgradePortableVaultRecovery>()
        val proposal = object : PortableVaultUpgradeProposal("new phrase") {}
        coEvery { upgrade.propose() } returns Outcome.Success(proposal)
        val presenter = openRecoveryPrompt(upgrade) { visible.value }
        onNode(hasSetTextAction()).performTextInput("master")
        onNodeWithText("Continue").performClick()
        onNodeWithText("Upgrade to 24-word phrase").performScrollTo().performClick()
        onNodeWithText("new phrase").assertIsDisplayed()
        onNodeWithText("old password").assertDoesNotExist()
        onNodeWithText("I have saved this phrase").performScrollTo().assertIsDisplayed()
        runOnIdle { visible.value = false }
        onNodeWithText("new phrase").assertDoesNotExist()
        runOnIdle {
            assertNull(presenter.recoveryProposal.value)
            assertNull(presenter.portableVaultAccess.value)
            assertFalse(presenter.portableVaultDialogVisible.value)
        }
        coVerify(exactly = 0) { upgrade.commit(any()) }
    }

    private fun ComposeUiTest.openRecoveryPrompt(
        upgrade: UpgradePortableVaultRecovery? = null,
        visible: () -> Boolean = { true },
    ): SettingsViewModel {
        val access = PortableVaultAccess(
            profileDirectory = "profile",
            pkcs12Path = null,
            certificatePath = null,
            vaultPath = "profile/vault",
            recoveryPassword = "old password",
            recoveryFormat = PortableVaultRecoveryFormat.LegacyBase64Url,
            status = PortableVaultStatus.Ready,
        )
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
            verifyMasterPassword = mockk { coEvery { this@mockk.invoke("master") } returns true },
            observeSessionLock = mockk { coEvery { this@mockk.invoke(Unit) } returns emptyFlow() },
            getPortableVaultAccess = mockk { coEvery { this@mockk.invoke() } returns Outcome.Success(access) },
            upgradePortableVaultRecovery = upgrade,
        )
        setContent {
            if (visible()) SettingsScreen(
                navController = rememberNavController(),
                presenter = presenter,
                snackbarHostState = remember { SnackbarHostState() },
                onThemeModeChanged = {},
            )
        }

        onNodeWithText("Portable Vault Recovery").performClick()
        onNodeWithText("Confirm it's you").assertIsDisplayed()
        return presenter
    }
}
