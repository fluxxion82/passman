package ai.passman.screens.ui.login

import ai.passman.design.login.LoginContent
import ai.passman.screens.ui.runWindowTest
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import kotlin.test.Test
import kotlin.test.assertEquals

@OptIn(ExperimentalTestApi::class)
class LoginFocusTest {
    @Test
    fun `an initially remembered username focuses the password`() = runWindowTest(800, 800) {
        showLogin(mutableStateOf("alice"))

        field("Password").assertIsFocused()
    }

    @Test
    fun `a remembered username arriving after the first frame focuses the password`() = runWindowTest(800, 800) {
        val username = mutableStateOf("")
        showLogin(username)
        field("Username").assertIsFocused()

        runOnIdle { username.value = "alice" }

        field("Password").assertIsFocused()
    }

    @Test
    fun `an empty username starts focused`() = runWindowTest(800, 800) {
        showLogin(mutableStateOf(""))

        field("Username").assertIsFocused()
    }

    @Test
    fun `typing into an empty username keeps the username focused`() = runWindowTest(800, 800) {
        val username = mutableStateOf("")
        showLogin(username)
        val usernameField = field("Username").assertIsFocused()

        usernameField.performTextInput("bob")

        usernameField.assertIsFocused()
        runOnIdle { assertEquals("bob", username.value) }
    }

    @Test
    fun `clearing and replacing a remembered username keeps the username focused`() = runWindowTest(800, 800) {
        val username = mutableStateOf("alice")
        showLogin(username)
        val usernameField = field("Username").performClick().assertIsFocused()

        usernameField.performTextClearance()
        usernameField.assertIsFocused()
        runOnIdle { assertEquals("", username.value) }

        usernameField.performTextInput("bob")

        usernameField.assertIsFocused()
        runOnIdle { assertEquals("bob", username.value) }
    }

    @Test
    fun `picking another username from the chevron focuses the password`() = runWindowTest(800, 800) {
        val username = mutableStateOf("alice")
        showLogin(username, knownUsernames = listOf("alice", "bob"))
        field("Username").performSemanticsAction(SemanticsActions.RequestFocus).assertIsFocused()

        val chevron = hasClickAction() and hasAnyAncestor(hasText("alice"))
        onNode(chevron, useUnmergedTree = true).performClick()
        onNodeWithText("bob").performClick()

        field("Password").assertIsFocused()
        runOnIdle { assertEquals("bob", username.value) }
    }

    private fun ComposeUiTest.field(label: String) = onNode(hasSetTextAction() and hasText(label))

    private fun ComposeUiTest.showLogin(
        username: MutableState<String>,
        knownUsernames: List<String> = emptyList(),
    ) {
        setContent {
            LoginContent(
                userName = username.value,
                password = "",
                isLoading = false,
                knownUsernames = knownUsernames,
                onUsernameChange = { username.value = it },
                onPasswordChange = {},
                onLogin = {},
            )
        }
    }
}
