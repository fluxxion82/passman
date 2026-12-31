package ai.passman.screens.ui.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.ExecuteReconcileAction
import ai.passman.domain.settings.exception.TransferFailure
import ai.passman.domain.settings.model.ReconcileAction
import ai.passman.viewmodel.settings.ReconcileViewModel
import androidx.compose.material3.Text
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.click
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performMouseInput
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertEquals

@OptIn(ExperimentalTestApi::class)
class ReconcileScreenTest {
    private val actions = mutableListOf<ReconcileAction>()
    private lateinit var nav: NavHostController

    @Test
    fun `the choices offer merge overwrite and discard without skip`() = runComposeUiTest {
        showReconcile()

        assertChoices()
        onNodeWithText("Skip").assertDoesNotExist()
    }

    @Test
    fun `overwrite dispatches only Overwrite and only after confirmation`() = runComposeUiTest {
        showReconcile()

        openOverwrite()
        onNodeWithText("Overwrite").performClick()

        assertActions(listOf(ReconcileAction.Overwrite))
    }

    @Test
    fun `discard dispatches only Delete and only after confirmation`() = runComposeUiTest {
        showReconcile()

        openDiscard()
        onNodeWithText("Discard").performClick()

        assertActions(listOf(ReconcileAction.Delete))
    }

    @Test
    fun `cancelling overwrite returns to the choices without dispatching`() = runComposeUiTest {
        showReconcile()

        openOverwrite()
        onNodeWithText("Cancel").performClick()

        assertChoices()
        assertActions(emptyList())
    }

    @Test
    fun `cancelling discard returns to the choices without dispatching`() = runComposeUiTest {
        showReconcile()

        openDiscard()
        onNodeWithText("Cancel").performClick()

        assertChoices()
        assertActions(emptyList())
    }

    @Test
    fun `clicking outside each confirmation returns to the choices without dispatching`() = runComposeUiTest {
        showReconcile()

        openOverwrite()
        onNode(isDialog()).performMouseInput { click(Offset(5f, 5f)) }
        assertChoices()
        assertActions(emptyList())

        openDiscard()
        onNode(isDialog()).performMouseInput { click(Offset(5f, 5f)) }
        assertChoices()
        assertActions(emptyList())
    }

    @Test
    fun `merge dispatches only Merge without confirmation`() = runComposeUiTest {
        showReconcile()

        onNodeWithText("Merge").performClick()

        assertActions(listOf(ReconcileAction.Merge))
        onNodeWithText("Cancel").assertDoesNotExist()
    }

    @Test
    fun `overwrite keeps what arrived and replaces local changes made before completion`() = runComposeUiTest {
        showReconcile()
        openOverwrite()

        assertWarningContains("The received side is kept and the vault on this device is replaced.")
        assertWarningContains("changes you make here before the overwrite finishes are replaced too.")
        assertWarningContains("Passman tries the newest first.")
        assertWarningContains("After one replaces your vault, older copies that can be opened are discarded.")
        assertWarningContains("Unreadable copies are kept.")
    }

    @Test
    fun `discard covers interrupted receipts and leaves this device's vault unchanged`() = runComposeUiTest {
        showReconcile()
        openDiscard()

        assertWarningContains("This tries to delete every received vault this screen can act on")
        assertWarningContains("including copies left by an interrupted transfer or reconcile.")
        assertWarningContains("Some may have arrived while another account was signed in.")
        assertWarningContains("The vault you are using on this device is not changed.")
    }

    @Test
    fun `a refused overwrite shows the reason on the choices and stays on the screen`() = runComposeUiTest {
        val message = "The staged vault could not be read"
        showReconcile(Outcome.Error(message, TransferFailure.GeneralTransferFailure))

        openOverwrite()
        onNodeWithText("Overwrite").performClick()

        assertActions(listOf(ReconcileAction.Overwrite))
        assertChoices()
        onNodeWithText(message).assertIsDisplayed()
    }

    private fun ComposeUiTest.showReconcile(outcome: Outcome<Unit> = Outcome.Success(Unit)) {
        val execute = mockk<ExecuteReconcileAction>()
        coEvery { execute(capture(actions)) } returns outcome
        val presenter = ReconcileViewModel(execute)

        setContent {
            nav = rememberNavController()
            NavHost(navController = nav, startDestination = "transfer") {
                composable("transfer") { Text("Transfer") }
                composable("reconcile") { ReconcileScreen(navController = nav, presenter = presenter) }
            }
        }
        runOnIdle { nav.navigate("reconcile") }
        waitForIdle()
    }

    private fun ComposeUiTest.assertActions(expected: List<ReconcileAction>) {
        runOnIdle { assertEquals(expected, actions) }
    }

    private fun ComposeUiTest.assertChoices() {
        runOnIdle { assertEquals("reconcile", nav.currentDestination?.route) }
        onNodeWithText("Merge").assertIsDisplayed()
        onNodeWithText("Overwrite").assertIsDisplayed()
        onNodeWithText("Discard received vaults").assertIsDisplayed()
        onNodeWithText("Cancel").assertDoesNotExist()
    }

    private fun ComposeUiTest.openOverwrite() {
        onNodeWithText("Overwrite").performClick()
        assertActions(emptyList())
        onNodeWithText("Overwrite this device's vault?").assertIsDisplayed()
        onNodeWithText("Merge").assertDoesNotExist()
        onNodeWithText("Discard received vaults").assertDoesNotExist()
    }

    private fun ComposeUiTest.openDiscard() {
        onNodeWithText("Discard received vaults").performClick()
        assertActions(emptyList())
        onNodeWithText("Discard received vaults?").assertIsDisplayed()
        onNodeWithText("Merge").assertDoesNotExist()
        onNodeWithText("Overwrite").assertDoesNotExist()
        onNodeWithText("Discard received vaults").assertDoesNotExist()
    }

    private fun ComposeUiTest.assertWarningContains(text: String) {
        onNodeWithText(text, substring = true, ignoreCase = true).assertIsDisplayed()
    }
}
