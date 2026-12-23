package ai.passman.screens.ui.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.model.ClipboardExpiry
import ai.passman.domain.settings.model.ThemeMode
import ai.passman.domain.user.ChangeUserPassword.ChangePasswordRequest
import ai.passman.domain.user.models.BiometricUnlockState
import ai.passman.viewmodel.settings.SettingsViewModel
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.remember
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.navigation.compose.rememberNavController
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.emptyFlow

@OptIn(ExperimentalTestApi::class)
class ChangePasswordDialogTest {
    private val requests = mutableListOf<ChangePasswordRequest>()

    @Test
    fun `Enter shows a confirmation mismatch without starting a change`() = runComposeUiTest {
        fillDialog(confirmation = "mistyped-password")
        onNodeWithText("Confirm New Password").performKeyInput { pressKey(Key.Enter) }

        onNodeWithText("Passwords do not match").assertIsDisplayed()
        runOnIdle { assertTrue(requests.isEmpty()) }
    }

    @Test
    fun `Next shows a confirmation mismatch without starting a change`() = runComposeUiTest {
        fillDialog(confirmation = "mistyped-password")
        onNodeWithText("Next").performClick()

        onNodeWithText("Passwords do not match").assertIsDisplayed()
        runOnIdle { assertTrue(requests.isEmpty()) }
    }

    @Test
    fun `Enter submits exactly once when the confirmation matches`() = runComposeUiTest {
        fillDialog(confirmation = NEW_PASSWORD)
        onNodeWithText("Confirm New Password").performKeyInput { pressKey(Key.Enter) }

        runOnIdle { assertEquals(listOf(ChangePasswordRequest(OLD_PASSWORD, NEW_PASSWORD)), requests) }
    }

    @Test
    fun `the confirmation is masked and can be revealed independently`() = runComposeUiTest {
        val confirmation = "mistyped-password"
        fillDialog(confirmation)
        onNodeWithText("Confirm New Password").assertIsDisplayed()
        assertEquals("•".repeat(confirmation.length), fieldText("Confirm New Password"))

        onNodeWithContentDescription("Toggle confirm password visibility").performClick()
        assertEquals(confirmation, fieldText("Confirm New Password"))
        assertEquals("•".repeat(NEW_PASSWORD.length), fieldText("New Password"))
    }

    private fun ComposeUiTest.fieldText(label: String): String =
        onNodeWithText(label).fetchSemanticsNode().config[SemanticsProperties.EditableText].text

    private fun ComposeUiTest.fillDialog(confirmation: String) {
        val presenter = SettingsViewModel(
            changeUserPassword = mockk {
                coEvery { this@mockk.invoke(capture(requests)) } returns Outcome.Success(Unit)
            },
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
        )
        setContent {
            SettingsScreen(
                navController = rememberNavController(),
                presenter = presenter,
                snackbarHostState = remember { SnackbarHostState() },
                onThemeModeChanged = {},
            )
        }

        onNodeWithText("Change User Password").performClick()
        onNodeWithText("Old Password").performTextInput(OLD_PASSWORD)
        onNodeWithText("New Password").performTextInput(NEW_PASSWORD)
        onNodeWithText("Confirm New Password").performTextInput(confirmation)
    }
}

private const val OLD_PASSWORD = "old-master-password"
private const val NEW_PASSWORD = "correct-horse-battery-staple"
