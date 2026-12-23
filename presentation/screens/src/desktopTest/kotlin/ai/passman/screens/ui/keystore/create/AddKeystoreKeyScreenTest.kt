package ai.passman.screens.ui.keystore.create

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.AddKeystoreKey
import ai.passman.domain.keystore.GetKeystore
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.password.AddPassword
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.user.exception.AuthFailure
import ai.passman.viewmodel.keystore.create.AddKeystoreKeyViewModel
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.onNodeWithContentDescription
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
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.job
import kotlinx.coroutines.withContext

@OptIn(ExperimentalTestApi::class)
class AddKeystoreKeyScreenTest {
    private val getKeystore = mockk<GetKeystore>()
    private val addKey = mockk<AddKeystoreKey>()
    private val addPassword = mockk<AddPassword>()
    private val copyToClipboard = mockk<CopyToClipboard>()
    private val store = KeyStoreInfo("/tmp/store.pfx", "store", "", emptyList(), KeyStoreType.PKCS12)
    private val host = SnackbarHostState()

    @Test
    fun generate_fillsTheKeyPasswordFieldAndUsesThatPasswordAfterAcknowledgement() = runComposeUiTest {
        val requests = mutableListOf<AddKeystoreKey.UpdateKeystoreRequest>()
        coEvery { addKey(capture(requests)) } returns Outcome.Success(Unit)
        val nav = openForm()
        onNodeWithContentDescription("Generate a new password").performScrollTo().performClick()
        onNodeWithContentDescription("Toggle key password visibility").performClick()
        val displayed = field("Key password").assertIsDisplayed().fetchSemanticsNode()
            .config[SemanticsProperties.EditableText].text
        assertTrue(displayed.isNotEmpty(), "Generate must fill the visible Key password field")
        submit()
        onNodeWithText("Keep your generated password").assertIsDisplayed()
        coVerify(exactly = 0) { addKey(any()) }
        onNodeWithText("I have kept it").performClick()
        runOnIdle {
            assertTrue(requests.single().newKeyPassword == displayed)
            assertTrue(requests.single().keystorePassword == "typed store")
            assertEquals("keys", nav.currentDestination?.route)
        }
        coVerify(exactly = 0) { addPassword(any()) }
    }

    @Test
    fun unconfirmedSave_survivesEscapeAndClosesFormOnlyAfterAcknowledgement() = runComposeUiTest {
        val requests = mutableListOf<AddKeystoreKey.UpdateKeystoreRequest>()
        val copied = mutableListOf<String>()
        coEvery { addKey(capture(requests)) } returns Outcome.Success(Unit)
        coEvery { addPassword(any()) } returns false
        coEvery { copyToClipboard(capture(copied)) } returns Unit
        val nav = openForm()
        onNodeWithContentDescription("Generate a new password").performScrollTo().performClick()
        submit()
        onNodeWithText("I have kept it").requestFocus().performKeyInput { pressKey(Key.Escape) }
        onNodeWithText("Keep your generated password").assertDoesNotExist()
        coVerify(exactly = 0) { addKey(any()) }

        onNode(isToggleable()).performScrollTo().performClick()
        submit()
        onNodeWithText("Copy").performScrollTo().performClick()
        onNodeWithText("I have kept it").performClick()
        onNodeWithText("Password save unconfirmed").assertIsDisplayed()
        onNodeWithText("The key was added.", substring = true).assertIsDisplayed()
        onNode(hasText("Key password") and hasAnyAncestor(isDialog())).performScrollTo().assertIsDisplayed()
        onNode(hasText("Keystore password") and hasAnyAncestor(isDialog())).assertDoesNotExist()
        onNodeWithText("Copy").performScrollTo().performClick()
        onNodeWithText("Cancel").assertDoesNotExist()
        onNodeWithText("I have kept it").requestFocus().performKeyInput { pressKey(Key.Escape) }
        onNodeWithText("Password save unconfirmed").assertIsDisplayed()
        runOnIdle {
            val submitted = requests.single().newKeyPassword
            assertTrue(!submitted.isNullOrEmpty() && submitted != "typed store")
            assertEquals(2, copied.size)
            assertTrue(copied[0] == submitted, "The keep prompt must copy the submitted key password")
            assertTrue(copied[1] == submitted, "The recovery prompt must copy the submitted key password")
            assertEquals("form", nav.currentDestination?.route)
        }
        onNodeWithText("I have kept it").performClick()
        onNodeWithText("Password save unconfirmed").assertDoesNotExist()
        runOnIdle { assertEquals("keys", nav.currentDestination?.route) }
        coVerify(exactly = 1) { addKey(any()) }
        coVerify(exactly = 1) { addPassword(any()) }
    }

    @Test
    fun poppingFormDuringAddition_cancelsWithoutInsertion() = runComposeUiTest {
        val started = CompletableDeferred<Unit>()
        val finish = CompletableDeferred<Unit>()
        val published = CompletableDeferred<Unit>()
        lateinit var addition: Job
        coEvery { addKey(any()) } coAnswers {
            addition = currentCoroutineContext().job
            started.complete(Unit)
            withContext(NonCancellable) { finish.await() }
            published.complete(Unit)
            Outcome.Success(Unit)
        }
        coEvery { addPassword(any()) } returns true
        val nav = openForm()
        onNodeWithContentDescription("Generate a new password").performScrollTo().performClick()
        onNode(isToggleable()).performScrollTo().performClick()
        submit()
        onNodeWithText("Keep your generated password").assertIsDisplayed()
        coVerify(exactly = 0) { addKey(any()) }
        onNodeWithText("I have kept it").performClick()
        waitUntil(timeoutMillis = 10_000L) { started.isCompleted }
        val routes = mutableListOf<String>()
        try {
            runOnIdle {
                nav.addOnDestinationChangedListener { _, destination, _ -> routes.add(destination.route.orEmpty()) }
                assertTrue(nav.popBackStack())
            }
            waitForIdle()
            waitUntil(timeoutMillis = 10_000L) { addition.isCancelled }
            assertTrue(!published.isCompleted)
        } finally {
            finish.complete(Unit)
        }
        waitUntil(timeoutMillis = 10_000L) { addition.isCompleted }
        runOnIdle {
            assertTrue(published.isCompleted, "The addition must return success after the form is disposed")
            assertEquals(listOf("form", "keys"), routes)
            assertEquals("keys", nav.currentDestination?.route)
        }
        coVerify(exactly = 1) { addKey(any()) }
        coVerify(exactly = 0) { addPassword(any()) }
    }

    @Test
    fun ordinaryError_keepsAddingKeyPrefix() = runComposeUiTest {
        coEvery { addKey(any()) } returns Outcome.Error("Alias already exists", AuthFailure.KeystoreCreationFailure)
        openForm()
        field("Key password").performTextInput("typed key")
        submit()
        assertSnackbar("Error adding key: Alias already exists")
    }

    @Test
    fun lookupError_keepsAddingKeyPrefix() = runComposeUiTest {
        openForm(KeystoreLookup.Unavailable)
        assertSnackbar("Error adding key: the keystore could not be read")
    }

    @Test
    fun unknownAdditionWithoutSave_showsUnprefixedWarning() = runComposeUiTest {
        coEvery { addKey(any()) } throws IllegalStateException("Event failed")
        val nav = openForm()
        field("Key password").performTextInput("typed key")
        submit()
        assertSnackbar("The key may or may not have been added, so check the keystore's key list.")
        runOnIdle { assertEquals("form", nav.currentDestination?.route) }
        coVerify(exactly = 0) { addPassword(any()) }
    }

    private fun ComposeUiTest.openForm(lookup: KeystoreLookup = KeystoreLookup.Found(store)): NavHostController {
        coEvery { getKeystore(any()) } returns flowOf(lookup)
        lateinit var nav: NavHostController
        setContent {
            nav = rememberNavController()
            NavHost(navController = nav, startDestination = "keys") {
                composable("keys") { Text("Keys") }
                composable("form") {
                    val presenter = viewModel {
                        AddKeystoreKeyViewModel(store.path, store.name, getKeystore, addKey, addPassword, copyToClipboard)
                    }
                    AddKeystoreKeyScreen(nav, host, presenter)
                }
            }
        }
        runOnIdle { nav.navigate("form") }
        waitForIdle()
        field("Key alias").performTextInput("signing")
        field("Keystore password").performScrollTo().performTextInput("typed store")
        return nav
    }

    private fun ComposeUiTest.field(label: String) = onNode(hasText(label) and hasSetTextAction())

    private fun ComposeUiTest.submit() {
        onNodeWithText("Add key").performScrollTo().performClick()
    }

    private fun ComposeUiTest.assertSnackbar(message: String) {
        waitUntil(timeoutMillis = 10_000L) { host.currentSnackbarData != null }
        runOnIdle { assertEquals(message, host.currentSnackbarData?.visuals?.message) }
    }
}
