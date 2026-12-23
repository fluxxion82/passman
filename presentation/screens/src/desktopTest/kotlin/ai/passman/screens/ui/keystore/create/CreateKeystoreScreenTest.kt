package ai.passman.screens.ui.keystore.create

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.CreateKeyStore as CreateStore
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.password.AddPassword
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.user.exception.AuthFailure
import ai.passman.viewmodel.keystore.create.CreateKeyStoreViewModel
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.requestFocus
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation

@OptIn(ExperimentalTestApi::class)
class CreateKeystoreScreenTest {
    private val create = mockk<CreateStore>()
    private val add = mockk<AddPassword>()
    private val copyToClipboard = mockk<CopyToClipboard>()

    @Test
    fun unconfirmedSaves_showBothPasswordsAndRequireAcknowledgementToLeave() = runComposeUiTest {
        val requests = mutableListOf<CreateStore.CreateRequest>()
        val copied = mutableListOf<String>()
        coEvery { create(capture(requests)) } returns Outcome.Success(mockk<KeyStoreInfo>())
        coEvery { add(any()) } returns false
        coEvery { copyToClipboard(capture(copied)) } returns Unit
        val nav = openForm()

        onAllNodesWithContentDescription("generate new password")[0].performScrollTo().performClick()
        onNodeWithText("Create").performScrollTo().performClick()
        onNodeWithText("Keep your generated password").assertIsDisplayed()
        onNodeWithText("I have kept it").requestFocus().performKeyInput { pressKey(Key.Escape) }
        onNodeWithText("Keep your generated password").assertDoesNotExist()
        coVerify(exactly = 0) { create(any()) }

        onAllNodesWithContentDescription("generate new password")[1].performScrollTo().performClick()
        requestBothSavesAndSubmit()
        onNodeWithText("Keep your generated passwords").assertIsDisplayed()
        onNodeWithText("I have kept them").performClick()
        onNodeWithText("Password saves unconfirmed").assertIsDisplayed()
        onNodeWithText("The keystore was created.", substring = true).assertIsDisplayed()
        onNode(hasText("Keystore password") and hasAnyAncestor(isDialog())).performScrollTo().assertIsDisplayed()
        onNode(hasText("Alias password") and hasAnyAncestor(isDialog())).performScrollTo().assertIsDisplayed()
        val copyButtons = onAllNodesWithText("Copy")
        copyButtons.assertCountEquals(2)
        copyButtons[0].performScrollTo().performClick()
        runOnIdle { assertTrue(copied.single() == requests.single().keystorePassword) }
        copyButtons[1].performScrollTo().performClick()
        runOnIdle {
            assertEquals(2, copied.size)
            assertTrue(copied[1] == requests.single().aliasPassword)
        }
        onNodeWithText("Cancel").assertDoesNotExist()
        onNodeWithText("I have kept them").requestFocus().performKeyInput { pressKey(Key.Escape) }
        onNodeWithText("Password saves unconfirmed").assertIsDisplayed()
        runOnIdle { assertEquals("form", nav.currentDestination?.route) }

        onNodeWithText("I have kept them").performClick()
        onNodeWithText("Password saves unconfirmed").assertDoesNotExist()
        runOnIdle { assertEquals("stores", nav.currentDestination?.route) }
        coVerify(exactly = 1) { create(any()) }
        coVerify(exactly = 2) { add(any()) }
    }

    @Test
    fun poppingFormDuringCreation_cancelsWithoutInsertion() = runComposeUiTest {
        val started = CompletableDeferred<Unit>()
        val cancelled = CompletableDeferred<Unit>()
        coEvery { create(any()) } coAnswers {
            started.complete(Unit)
            try {
                awaitCancellation()
            } finally {
                cancelled.complete(Unit)
            }
        }
        coEvery { add(any()) } returns true
        val nav = openForm()
        typePasswords()
        requestBothSavesAndSubmit()
        waitUntil(timeoutMillis = 10_000L) { started.isCompleted }
        runOnIdle { nav.popBackStack() }
        waitForIdle()
        waitUntil(timeoutMillis = 10_000L) { cancelled.isCompleted }
        runOnIdle { assertEquals("stores", nav.currentDestination?.route) }
        coVerify(exactly = 0) { add(any()) }
    }

    @Test
    fun unknownCreation_explainsThatSavesWereSkippedAndKeepsFormOpen() = runComposeUiTest {
        coEvery { create(any()) } throws IllegalStateException("Event failed")
        val nav = openForm()
        typePasswords()
        requestBothSavesAndSubmit()
        onNodeWithText("Passwords not saved").assertIsDisplayed()
        onNodeWithText("check the keystore list", substring = true).assertIsDisplayed()
        onNodeWithText("These passwords were not added to your password list.", substring = true).assertIsDisplayed()
        onNodeWithText("I have kept them").performClick()
        onNodeWithText("Passwords not saved").assertDoesNotExist()
        onNodeWithText("Create").assertExists()
        runOnIdle { assertEquals("form", nav.currentDestination?.route) }
        coVerify(exactly = 1) { create(any()) }
        coVerify(exactly = 0) { add(any()) }
    }

    @Test
    fun creationError_showsSnackbarAndAllowsRetry() = runComposeUiTest {
        coEvery { create(any()) } returns Outcome.Error("Name in use", AuthFailure.KeystoreCreationFailure)
        val host = SnackbarHostState()
        val nav = openForm(host)
        typePasswords()
        requestBothSavesAndSubmit()
        waitUntil(timeoutMillis = 10_000L) { host.currentSnackbarData != null }
        runOnIdle {
            assertEquals("Failed to create: Name in use", host.currentSnackbarData?.visuals?.message)
            assertEquals("form", nav.currentDestination?.route)
        }
        onNodeWithText("Create").performScrollTo().performClick()
        waitForIdle()
        coVerify(exactly = 2) { create(any()) }
        coVerify(exactly = 0) { add(any()) }
    }

    private fun ComposeUiTest.openForm(host: SnackbarHostState = SnackbarHostState()): NavHostController {
        lateinit var nav: NavHostController
        setContent {
            nav = rememberNavController()
            NavHost(navController = nav, startDestination = "stores") {
                composable("stores") { Text("Keystores") }
                composable("form") {
                    CreateKeyStore(nav, viewModel { CreateKeyStoreViewModel(create, add, copyToClipboard) }, host)
                }
            }
        }
        runOnIdle { nav.navigate("form") }
        waitForIdle()
        field("Keystore name").performTextInput("release")
        field("Key alias").performTextInput("signing")
        return nav
    }

    private fun ComposeUiTest.field(label: String) = onNode(hasText(label) and hasSetTextAction())

    private fun ComposeUiTest.typePasswords() {
        field("Keystore password").performTextInput("typed store")
        field("Alias password").performTextInput("typed key")
    }

    private fun ComposeUiTest.requestBothSavesAndSubmit() {
        onAllNodes(isToggleable())[0].performScrollTo().performClick()
        onAllNodes(isToggleable())[1].performScrollTo().performClick()
        onNodeWithText("Create").performScrollTo().performClick()
    }
}
