package ai.passman.screens.ui

import ai.passman.design.login.LoginContent
import ai.passman.design.signup.SignUpContent
import ai.passman.domain.user.models.PasswordStrength
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasAnyDescendant
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.v2.runDesktopComposeUiTest
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.toSize
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@OptIn(ExperimentalTestApi::class)
class ShortWindowTest {
    @Test
    fun `login can be submitted at 320x360`() = checkSubmission(Form.Login, 320, 360)

    @Test
    fun `login can be submitted at 800x400`() = checkSubmission(Form.Login, 800, 400)

    @Test
    fun `signup with fingerprint enrolment can be submitted at 320x360`() = checkSubmission(Form.Signup, 320, 360)

    @Test
    fun `signup with fingerprint enrolment can be submitted at 800x400`() = checkSubmission(Form.Signup, 800, 400)

    @Test
    fun `login can be submitted at 320x360 with double size text`() =
        checkSubmission(Form.Login, 320, 360, fontScale = 2f)

    @Test
    fun `signup can be submitted at 320x360 with double size text`() =
        checkSubmission(Form.Signup, 320, 360, fontScale = 2f)

    @Test
    fun `login stays below the back bar when scrolled to the end`() = checkBackBar(Form.Login)

    @Test
    fun `signup stays below the back bar when scrolled to the end`() = checkBackBar(Form.Signup)

    @Test
    fun `login fits below the back bar without scrolling at 800x800`() = checkFullForm(Form.Login)

    @Test
    fun `signup fits below the back bar without scrolling at 800x800`() = checkFullForm(Form.Signup)

    @Test
    fun `login password and submit button are reachable at 320x100`() = checkAboveKeyboard(Form.Login)

    @Test
    fun `signup password and submit button are reachable at 320x100`() = checkAboveKeyboard(Form.Signup)

    @Test
    fun `signup keeps 120 dp for scrolling when the parent gives it unbounded height`() = runWindowTest(320, 180) { window ->
        setContent {
            Box(Modifier.wrapContentHeight(unbounded = true)) {
                SignUpContent(
                    userName = "",
                    password = "",
                    confirmPassword = "",
                    passwordStrength = PasswordStrength.Weak,
                    isLoading = false,
                    onUsernameChange = {},
                    onPasswordChange = {},
                    onConfirmPasswordChange = {},
                    onSignup = {},
                )
            }
        }

        assertEquals(60.dp, onNodeWithText("PassMan").getUnclippedBoundsInRoot().top)
        onNodeWithText("Sign Up").performScrollTo().fetchSemanticsNode().assertFullyInside(window)
    }

    @Test
    fun `login suggestions close when the username scrolls out of view`() = runWindowTest(320, 240) {
        openSuggestions()
        val viewport = onNode(hasScrollAction() and hasAnyDescendant(hasText("Login")))
        val range = viewport.fetchSemanticsNode().config[SemanticsProperties.VerticalScrollAxisRange]
        viewport.performSemanticsAction(SemanticsActions.ScrollBy) { assertTrue(it(0f, range.maxValue())) }

        assertTrue(onNodeWithText("alice").fetchSemanticsNode().boundsInWindow.isEmpty)
        onNodeWithText("bob").assertDoesNotExist()
    }

    @Test
    fun `login suggestions stay open when a small scroll keeps the username visible`() = runWindowTest(320, 240) {
        openSuggestions()
        val username = onNodeWithText("alice")
        val before = username.getUnclippedBoundsInRoot().top
        val viewport = onNode(hasScrollAction() and hasAnyDescendant(hasText("Login")))
        viewport.performSemanticsAction(SemanticsActions.ScrollBy) { assertTrue(it(0f, 10f)) }

        assertTrue(username.getUnclippedBoundsInRoot().top < before)
        username.assertIsDisplayed()
        onNodeWithText("bob").assertIsDisplayed()
    }

    private fun ComposeUiTest.openSuggestions() {
        showForm(Form.Login)
        val chevron = hasClickAction() and hasAnyAncestor(hasText("alice"))
        onNode(chevron, useUnmergedTree = true).performClick()
        onNodeWithText("bob").assertIsDisplayed()
    }

    private fun checkAboveKeyboard(form: Form) = runWindowTest(320, 100) { window ->
        var submissions = 0
        showForm(form, onSubmit = { submissions++ })

        val password = onNode(hasText("Password") and hasSetTextAction())
        password.performScrollTo().fetchSemanticsNode().assertFullyInside(window)
        password.performClick().assertIsFocused()

        val submit = onNode(hasText(form.submit) and hasClickAction())
        submit.performScrollTo().fetchSemanticsNode().assertFullyInside(window)
        submit.performClick()
        runOnIdle { assertEquals(1, submissions) }
    }

    private fun checkSubmission(form: Form, width: Int, height: Int, fontScale: Float = 1f) =
        runWindowTest(width, height) { window ->
            var submissions = 0
            var enrolled = false
            showForm(form, fontScale, onSubmit = { submissions++ }, onEnrol = { enrolled = it })

            if (form == Form.Signup) {
                val checkbox = onNode(isToggleable())
                checkbox.performScrollTo().fetchSemanticsNode().assertFullyInside(window)
                checkbox.performClick()
                runOnIdle { assertTrue(enrolled) }
            }
            val submit = onNode(hasText(form.submit) and hasClickAction())
            submit.performScrollTo().fetchSemanticsNode().assertFullyInside(window)
            submit.performClick()
            runOnIdle { assertEquals(1, submissions) }
        }

    private fun checkBackBar(form: Form) = runWindowTest(320, 360) {
        showForm(form)
        val viewport = onNode(hasScrollAction() and hasAnyDescendant(hasText(form.submit)))
        val range = viewport.fetchSemanticsNode().config[SemanticsProperties.VerticalScrollAxisRange]
        viewport.performSemanticsAction(SemanticsActions.ScrollBy) { assertTrue(it(0f, range.maxValue())) }
        runOnIdle {
            assertTrue(range.maxValue() > 0f)
            assertEquals(range.maxValue(), range.value())
        }

        val top = with(density) { 100.dp.toPx() }
        for (control in formControls()) {
            val drawn = control.boundsInWindow
            assertTrue(drawn.isEmpty || drawn.top >= top, "Node ${control.id} drawn at $drawn")
        }
    }

    private fun checkFullForm(form: Form) = runWindowTest(800, 800) { window ->
        showForm(form)
        assertEquals(100.dp, onNodeWithText("PassMan").getUnclippedBoundsInRoot().top)
        onNode(hasText(form.submit) and hasClickAction()).assertExists()
        if (form == Form.Signup) onNode(isToggleable()).assertExists()
        for (control in formControls()) {
            control.assertFullyInside(window)
        }
    }

    private fun ComposeUiTest.formControls() = onAllNodes(
        hasClickAction() or hasSetTextAction() or
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text) or
            SemanticsMatcher.keyIsDefined(SemanticsProperties.ProgressBarRangeInfo),
        useUnmergedTree = true,
    ).fetchSemanticsNodes()

    private enum class Form(val submit: String) { Login("Login"), Signup("Sign Up") }

    private fun ComposeUiTest.showForm(
        form: Form,
        fontScale: Float = 1f,
        onSubmit: () -> Unit = {},
        onEnrol: (Boolean) -> Unit = {},
    ) {
        setContent {
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                when (form) {
                    Form.Login -> LoginContent(
                        userName = "alice",
                        password = "example",
                        isLoading = false,
                        knownUsernames = listOf("alice", "bob"),
                        canBioAuth = true,
                        onUsernameChange = {},
                        onPasswordChange = {},
                        onLogin = onSubmit,
                    )
                    Form.Signup -> SignUpContent(
                        userName = "alice",
                        password = "example",
                        confirmPassword = "example",
                        passwordStrength = PasswordStrength.Fair,
                        isLoading = false,
                        biometricOfferable = true,
                        onUsernameChange = {},
                        onPasswordChange = {},
                        onConfirmPasswordChange = {},
                        onSignup = onSubmit,
                        onEnrolBiometricChanged = onEnrol,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalTestApi::class)
internal fun runWindowTest(width: Int, height: Int, block: ComposeUiTest.(Rect) -> Unit) =
    runDesktopComposeUiTest(width = width, height = height) {
        // The desktop test surface uses one pixel per dp, including for dialog layers.
        block(Rect(0f, 0f, width.toFloat(), height.toFloat()))
    }

internal fun SemanticsNode.assertFullyInside(window: Rect) {
    val label = config.getOrNull(SemanticsProperties.Text) ?: "Node $id"
    val bounds = Rect(positionInWindow, size.toSize())
    assertTrue(!bounds.isEmpty, "$label has empty bounds $bounds")
    assertEquals(bounds, bounds.intersect(window), "$label extends outside $window")
    assertEquals(bounds, boundsInWindow, "$label is clipped")
}
