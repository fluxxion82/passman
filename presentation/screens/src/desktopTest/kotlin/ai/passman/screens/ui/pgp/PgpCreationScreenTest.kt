package ai.passman.screens.ui.pgp

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.password.AddPassword
import ai.passman.domain.pgp.AddSubKey
import ai.passman.domain.pgp.CreatePgpKeyPair
import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.ModifySubKey
import ai.passman.domain.pgp.UpdateUserId
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.SubKeyAction
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.pgp.model.UserIdAction
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.screens.ui.pgp.keys.AddPgpKeyScreen
import ai.passman.screens.ui.pgp.keys.AddSubKeyScreen
import ai.passman.screens.ui.pgp.keys.ModifySubKeyScreen
import ai.passman.screens.ui.pgp.userid.add.AddUserIdScreen
import ai.passman.screens.ui.pgp.userid.remove.RemoveUserIdScreen
import ai.passman.viewmodel.pgp.keys.ModifyPgpSubkeyViewModel
import ai.passman.viewmodel.pgp.keys.PgpAddKeyViewModel
import ai.passman.viewmodel.pgp.keys.PgpAddSubKeyViewModel
import ai.passman.viewmodel.pgp.userid.add.AddUserIdViewModel
import ai.passman.viewmodel.pgp.userid.remove.RemoveUserIdViewModel
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.requestFocus
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.compose.ui.text.AnnotatedString
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation

@OptIn(ExperimentalTestApi::class)
class PgpCreationScreenTest {
    @Test
    fun addPgpKey_showsKeySizeNoticeOnlyForBothEd25519ChoicesAndP256() = runComposeUiTest {
        val notice = "NIST is retiring this key size. It is still widely used and existing keys keep working."
        val requests = mutableListOf<CreatePgpKeyPair.CreatePgpKey>()
        val create = mockk<CreatePgpKeyPair>()
        coEvery { create(capture(requests)) } returns Outcome.Success("created")
        val vm = PgpAddKeyViewModel(create, mockk(), mockk())
        val host = SnackbarHostState()
        openForm { AddPgpKeyScreen(it, host, vm) }

        onNodeWithText(notice).assertDoesNotExist()
        runOnIdle { vm.onAlgorithmSelected(PgpKeyAlgorithm.ED25519) }
        onNodeWithText(notice).assertIsDisplayed()
        runOnIdle { vm.onAlgorithmSelected(PgpKeyAlgorithm.ED448_X448) }
        onNodeWithText(notice).assertDoesNotExist()
        runOnIdle { vm.onAlgorithmSelected(PgpKeyAlgorithm.ED25519_X25519) }
        onNodeWithText(notice).assertIsDisplayed()

        runOnIdle { vm.onAlgorithmSelected(PgpKeyAlgorithm.ECDSA_ECDH) }
        onNodeWithText(notice).assertDoesNotExist()
        runOnIdle { vm.onLengthSelected("521") }
        onNodeWithText(notice).assertDoesNotExist()
        runOnIdle { vm.onLengthSelected("256") }
        onNodeWithText(notice).assertIsDisplayed()

        field("Password").performTextInput("key passphrase")
        onNodeWithText("Create Key").performClick()
        runOnIdle {
            val request = requests.single()
            assertEquals(PgpKeyAlgorithm.ECDSA_ECDH, request.algorithm)
            assertEquals(256, request.length)
        }
    }

    @Test
    fun addPgpKey_unconfirmedSaveRequiresAcknowledgementEvenAfterEscape() = runComposeUiTest {
        val create = mockk<CreatePgpKeyPair>()
        val add = mockk<AddPassword>()
        coEvery { create(any()) } returns Outcome.Success("created")
        coEvery { add(any()) } returns false
        val clipboard = mockk<CopyToClipboard>()
        val copied = mutableListOf<String>()
        coEvery { clipboard(capture(copied)) } returns Unit
        val vm = PgpAddKeyViewModel(create, add, clipboard)
        val host = SnackbarHostState()
        val nav = openForm { AddPgpKeyScreen(it, host, vm) }

        onNodeWithContentDescription("generate new password").performClick()
        onNodeWithText("Create Key").performClick()
        onNodeWithText("Keep your generated password").assertIsDisplayed()
        onNodeWithText("I have kept it").requestFocus().performKeyInput { pressKey(Key.Escape) }
        onNodeWithText("Keep your generated password").assertDoesNotExist()
        runOnIdle { assertEquals("form", nav.currentDestination?.route, "Escape must cancel only the prompt") }
        coVerify(exactly = 0) { create(any()) }

        field("Password").performTextReplacement("")
        submitKeyWithSave()
        onNodeWithText("Keep your generated password").assertIsDisplayed()
        onNodeWithText("I have kept it").performClick()
        onNodeWithText("Password save unconfirmed").assertIsDisplayed()
        onNodeWithText("Cancel").assertDoesNotExist()
        onNodeWithText("Copy").assertIsDisplayed().performClick()
        runOnIdle { assertTrue(copied.single() == "key passphrase", "Copy must use the submitted password") }
        onNodeWithText("I have kept it").requestFocus().performKeyInput { pressKey(Key.Escape) }
        onNodeWithText("Password save unconfirmed").assertIsDisplayed()
        runOnIdle { assertEquals("form", nav.currentDestination?.route, "Escape must keep the form open") }

        onNodeWithText("I have kept it").performClick()
        onNodeWithText("Password save unconfirmed").assertDoesNotExist()
        runOnIdle { assertEquals("keys", nav.currentDestination?.route) }
        coVerify(exactly = 1) { create(any()) }
        coVerify(exactly = 1) { add(any()) }
    }

    @Test
    fun addPgpKey_copyFailureExplainsHowToKeepPasswordUntilCopySucceeds() = runComposeUiTest {
        val create = mockk<CreatePgpKeyPair>()
        val add = mockk<AddPassword>()
        val clipboard = mockk<CopyToClipboard>()
        coEvery { create(any()) } returns Outcome.Success("created")
        coEvery { add(any()) } returns false
        coEvery { clipboard(any()) } throws IllegalStateException("Clipboard busy") andThen Unit
        val vm = PgpAddKeyViewModel(create, add, clipboard)
        val host = SnackbarHostState()
        val nav = openForm { AddPgpKeyScreen(it, host, vm) }

        submitKeyWithSave()
        val notice = "Copy failed. Use the eye button to show the password and write it down."
        onNodeWithText("Copy").performClick()
        onNodeWithText(notice).assertIsDisplayed()
        onNodeWithText("Password save unconfirmed").assertIsDisplayed()
        onNodeWithText("Copy").performClick()
        onNodeWithText(notice).assertDoesNotExist()
        onNodeWithText("Password save unconfirmed").assertIsDisplayed()
        runOnIdle { assertEquals("form", nav.currentDestination?.route) }
    }

    @Test
    fun addPgpKey_poppingFormCancelsCreationWithoutInsertion() = runComposeUiTest {
        val create = mockk<CreatePgpKeyPair>()
        val add = mockk<AddPassword>()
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
        val host = SnackbarHostState()
        val nav = openForm { AddPgpKeyScreen(it, host, viewModel { PgpAddKeyViewModel(create, add, mockk()) }) }

        submitKeyWithSave()
        waitUntil(timeoutMillis = 10_000L) { started.isCompleted }
        runOnIdle { nav.popBackStack() }
        waitForIdle()
        waitUntil(timeoutMillis = 10_000L) { cancelled.isCompleted }
        runOnIdle { assertEquals("keys", nav.currentDestination?.route) }
        coVerify(exactly = 0) { add(any()) }
    }

    @Test
    fun addPgpKey_keepsFormAfterErrorSnackbarDismissal() = runComposeUiTest {
        val create = mockk<CreatePgpKeyPair>()
        coEvery { create.invoke(any()) } returns Outcome.Error("Disk full", PgpFailure.GeneralPgpError("Disk full"))
        val vm = PgpAddKeyViewModel(create, mockk(), mockk())
        val host = SnackbarHostState()
        val nav = openForm { AddPgpKeyScreen(it, host, vm) }

        field("Name").performTextInput("Ada")
        field("Email").performTextInput("ada@example.com")
        field("Password").performTextInput("key passphrase")
        onNodeWithText("Create Key").performClick()

        checkFormAcrossDismissal(host, nav, "Disk full") {
            assertFieldValue("Name", "Ada")
            assertFieldValue("Email", "ada@example.com")
            assertFieldValue("Password", "key passphrase")
        }
    }

    @Test
    fun addSubKey_keepsFormAfterErrorSnackbarDismissal() = runComposeUiTest {
        val add = mockk<AddSubKey>()
        coEvery { add.invoke(any()) } returns Outcome.Error("Wrong password", PgpFailure.WrongPassword)
        val vm = PgpAddSubKeyViewModel(42L, keyLookup(), add)
        val host = SnackbarHostState()
        val nav = openForm { AddSubKeyScreen(it, host, vm) }

        field("Password").performTextInput("subkey passphrase")
        onNodeWithText("Add subkey").performClick()

        checkFormAcrossDismissal(host, nav, "Wrong password") {
            assertFieldValue("Password", "subkey passphrase")
        }
    }

    @Test
    fun addUserId_showsDuplicateEmailError() = runComposeUiTest {
        val vm = AddUserIdViewModel(42L, keyLookup(), mockk())
        openForm { AddUserIdScreen(it, vm) }

        field("Name").performTextInput("Ada")
        field("Email address").performTextInput("ada@example.com")
        field("Password").performTextInput("key passphrase")
        onNodeWithText("Add user ID").performClick()

        onNodeWithText("A user ID with this email already exists")
            .assertExists("Add User ID must explain that this email is already on the key")
            .assertIsDisplayed()
    }

    @Test
    fun addUserId_showsFailureAndKeepsIdentityForRetry() = runComposeUiTest {
        val update = mockk<UpdateUserId>()
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { update(any()) } coAnswers { result.await() } andThen Outcome.Success(Unit)
        val vm = AddUserIdViewModel(42L, keyLookup(), update)
        val nav = openForm { AddUserIdScreen(it, vm) }
        field("Name").performTextInput("Ada")
        field("Email address").performTextInput("work@example.com")

        checkInlineFailure(nav, "Add user ID", result) {
            assertFieldValue("Name", "Ada")
            assertFieldValue("Email address", "work@example.com")
        }
    }

    @Test
    fun removeUserId_showsFailureAndKeepsPasswordForRetry() = runComposeUiTest {
        val update = mockk<UpdateUserId>()
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { update(any()) } coAnswers { result.await() } andThen Outcome.Success(Unit)
        val vm = RemoveUserIdViewModel(42L, "Ada <ada@example.com>", UserIdAction.REMOVE, keyLookup(), update)
        val nav = openForm { RemoveUserIdScreen(it, vm) }

        checkInlineFailure(nav, "Remove user ID", result)
    }

    @Test
    fun revokeUserId_showsFailureAndKeepsPasswordForRetry() = runComposeUiTest {
        val update = mockk<UpdateUserId>()
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { update(any()) } coAnswers { result.await() } andThen Outcome.Success(Unit)
        val vm = RemoveUserIdViewModel(42L, "Ada <ada@example.com>", UserIdAction.REVOKE, keyLookup(), update)
        val nav = openForm { RemoveUserIdScreen(it, vm) }

        checkInlineFailure(nav, "Revoke user ID", result)
    }

    @Test
    fun modifySubkey_showsFailureAndKeepsPasswordForRetry() = runComposeUiTest {
        val modify = mockk<ModifySubKey>()
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { modify(any()) } coAnswers { result.await() } andThen Outcome.Success(Unit)
        val vm = ModifyPgpSubkeyViewModel(42L, "7", SubKeyAction.REVOKE, keyLookup(), modify)
        val nav = openForm { ModifySubKeyScreen(it, vm) }

        checkInlineFailure(nav, "Save changes", result)
    }

    private fun ComposeUiTest.checkInlineFailure(
        nav: NavHostController,
        button: String,
        result: CompletableDeferred<Outcome<Unit>>,
        checkIdentity: () -> Unit = {},
    ) {
        field("Password").performTextInput("typo")
        onNodeWithText(button).performClick()
        onNodeWithText(button).assertIsNotEnabled()
        runOnIdle { result.complete(Outcome.Error("Wrong password", PgpFailure.WrongPassword)) }
        onNodeWithText("Wrong password").assertExists("$button must explain a failed edit inline").assertIsDisplayed()
        assertFieldValue("Password", "typo")
        checkIdentity()

        field("Password").performTextReplacement("corrected")
        onNodeWithText("Wrong password").assertDoesNotExist()
        onNodeWithText(button).assertIsEnabled().performClick()
        runOnIdle { assertEquals("keys", nav.currentDestination?.route, "$button should close after a successful retry") }
    }

    @Test
    fun addUserId_missingKeyIsReportedOnlyAfterLookupFinishes() = runComposeUiTest {
        val lookup = mockk<GetPgpKey>()
        val result = CompletableDeferred<PgpKeyPair?>()
        coEvery { lookup(42L) } coAnswers { result.await() }
        val vm = AddUserIdViewModel(42L, lookup, mockk())
        openForm { AddUserIdScreen(it, vm) }

        onNodeWithText("This key could not be found").assertDoesNotExist()
        runOnIdle { result.complete(null) }
        onNodeWithText("This key could not be found")
            .assertExists("A finished lookup without a key must explain why the form cannot open")
            .assertIsDisplayed()
    }

    @Test
    fun addSubKey_successWhileErrorIsShowingClosesTheForm() = runComposeUiTest {
        val add = mockk<AddSubKey>()
        coEvery { add(any()) } returns Outcome.Error("Wrong password", PgpFailure.WrongPassword) andThen Outcome.Success(Unit)
        val vm = PgpAddSubKeyViewModel(42L, keyLookup(), add)
        val host = SnackbarHostState()
        val nav = openForm { AddSubKeyScreen(it, host, vm) }

        onNodeWithText("Add subkey").performClick()
        waitUntil(timeoutMillis = 10_000L) { host.currentSnackbarData != null }
        onNodeWithText("Add subkey").performClick()
        runOnIdle {
            assertEquals("keys", nav.currentDestination?.route, "A snackbar must not delay navigation on success")
        }
    }

    @Test
    fun addPgpKey_failureAfterEditingPendingFormStaysVisible() = runComposeUiTest {
        val create = mockk<CreatePgpKeyPair>()
        val result = CompletableDeferred<Outcome<String>>()
        coEvery { create(any()) } coAnswers { result.await() }
        val vm = PgpAddKeyViewModel(create, mockk(), mockk())
        val host = SnackbarHostState()
        openForm { AddPgpKeyScreen(it, host, vm) }

        onNodeWithText("Create Key").performClick()
        editBeforeFailure("Email", "edited@example.com") {
            result.complete(Outcome.Error("Disk full", PgpFailure.GeneralPgpError("Disk full")))
        }
        runOnIdle {
            assertEquals("Disk full", host.currentSnackbarData?.visuals?.message, "An earlier edit must not dismiss a new key failure")
        }
    }

    @Test
    fun addSubKey_failureAfterEditingPendingFormStaysVisible() = runComposeUiTest {
        val add = mockk<AddSubKey>()
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { add(any()) } coAnswers { result.await() }
        val vm = PgpAddSubKeyViewModel(42L, keyLookup(), add)
        val host = SnackbarHostState()
        openForm { AddSubKeyScreen(it, host, vm) }

        onNodeWithText("Add subkey").performClick()
        editBeforeFailure("Password", "edited") {
            result.complete(Outcome.Error("Wrong password", PgpFailure.WrongPassword))
        }
        runOnIdle {
            assertEquals("Wrong password", host.currentSnackbarData?.visuals?.message, "An earlier edit must not dismiss a new subkey failure")
        }
    }

    private fun ComposeUiTest.editBeforeFailure(label: String, value: String, fail: () -> Unit) {
        // Deliver the failure before the edit has had a chance to recompose the form.
        val setText = field(label).fetchSemanticsNode().config[SemanticsActions.SetText].action!!
        runOnIdle {
            setText(AnnotatedString(value))
            fail()
        }
        assertFieldValue(label, value)
    }

    @Test
    fun addPgpKey_editClearsTheErrorSnackbar() = runComposeUiTest {
        val create = mockk<CreatePgpKeyPair>()
        coEvery { create(any()) } returns Outcome.Error("Disk full", PgpFailure.GeneralPgpError("Disk full"))
        val vm = PgpAddKeyViewModel(create, mockk(), mockk())
        val host = SnackbarHostState()
        openForm { AddPgpKeyScreen(it, host, vm) }

        onNodeWithText("Create Key").performClick()
        waitUntil(timeoutMillis = 10_000L) { host.currentSnackbarData != null }
        field("Email").performTextInput("ada@example.com")
        runOnIdle { assertEquals(null, host.currentSnackbarData, "Editing the form must clear the previous failure") }
    }

    @Test
    fun addPgpKey_partialWriteDisablesCreationUntilIdentityChanges() = runComposeUiTest {
        val create = mockk<CreatePgpKeyPair>()
        coEvery { create(any()) } returns Outcome.Error("Public file missing", PgpFailure.PublicKeyFileNotWritten)
        val vm = PgpAddKeyViewModel(create, mockk(), mockk())
        val host = SnackbarHostState()
        val nav = openForm { AddPgpKeyScreen(it, host, vm) }

        field("Password").performTextInput("keep this")
        onNodeWithText("Create Key").performClick()
        checkFormAcrossDismissal(host, nav, "Public file missing") {
            assertFieldValue("Password", "keep this")
            onNodeWithText("Create Key").assertIsNotEnabled()
        }
        field("Name").performTextInput("New identity")
        onNodeWithText("Create Key").assertIsEnabled()
    }

    private fun ComposeUiTest.submitKeyWithSave() {
        field("Password").performTextInput("key passphrase")
        // Expiration is the first checkbox, saving the password is the second.
        onAllNodes(isToggleable())[1].performClick()
        onNodeWithText("Create Key").performClick()
    }

    private fun keyLookup(): GetPgpKey {
        val key = mockk<PgpKeyPair>(relaxed = true)
        every { key.publicKey.keyId } returns 42L
        every { key.publicKey.userIds } returns listOf(UserId("Ada", "ada@example.com", isRevoked = false))
        val getPgpKey = mockk<GetPgpKey>()
        coEvery { getPgpKey.invoke(42L) } returns key
        return getPgpKey
    }

    private fun ComposeUiTest.openForm(content: @Composable (NavHostController) -> Unit): NavHostController {
        lateinit var nav: NavHostController
        setContent {
            nav = rememberNavController()
            NavHost(navController = nav, startDestination = "keys") {
                composable("keys") { Text("Keys") }
                composable("form") { content(nav) }
            }
        }
        runOnIdle { nav.navigate("form") }
        waitForIdle()
        return nav
    }

    private fun ComposeUiTest.checkFormAcrossDismissal(
        host: SnackbarHostState,
        nav: NavHostController,
        message: String,
        checkFields: () -> Unit,
    ) {
        waitUntil(timeoutMillis = 10_000L) { host.currentSnackbarData != null }
        runOnIdle {
            assertEquals(message, host.currentSnackbarData?.visuals?.message, "Creation must report the error")
            assertEquals("form", nav.currentDestination?.route, "Reporting the error must keep the form open")
        }
        checkFields()
        runOnIdle { host.currentSnackbarData?.dismiss() }
        waitUntil(timeoutMillis = 10_000L) { host.currentSnackbarData == null }
        runOnIdle {
            assertEquals("form", nav.currentDestination?.route, "Dismissing the error must keep the creation form open")
        }
        checkFields()
    }

    private fun ComposeUiTest.field(label: String) = onNode(hasText(label) and hasSetTextAction())

    private fun ComposeUiTest.assertFieldValue(label: String, expected: String) {
        val value = field(label).fetchSemanticsNode().config[SemanticsProperties.InputText].text
        assertEquals(expected, value, "A failed submission must preserve the typed $label")
    }
}
