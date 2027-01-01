package ai.passman.screens.ui.passphrase

import ai.passman.design.PassmanTheme
import ai.passman.design.pass.AddEntryContent
import ai.passman.design.pass.PassDetailsContent
import ai.passman.design.passmanColors
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextInputSelection
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextRange
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@OptIn(ExperimentalTestApi::class)
class PasswordFieldTest {
    @Test
    fun `the add form keeps rapid password input in order`() = runComposeUiTest {
        assertRapidPasswordInput(editExisting = false)
    }

    @Test
    fun `the edit form keeps rapid password input in order`() = runComposeUiTest {
        assertRapidPasswordInput(editExisting = true)
    }

    @Test
    fun `the add form colours generated passwords and supports editing in the middle`() =
        runComposeUiTest {
            assertReplacementAndMidtextEdits(editExisting = false)
        }

    @Test
    fun `the edit form colours generated passwords and supports editing in the middle`() =
        runComposeUiTest {
            assertReplacementAndMidtextEdits(editExisting = true)
        }

    private fun ComposeUiTest.assertRapidPasswordInput(editExisting: Boolean) {
        var password by mutableStateOf("")
        lateinit var insertText: (AnnotatedString) -> Boolean
        setContent {
            PassmanTheme {
                LaunchedEffect(password) {
                    if (password == "a") {
                        assertTrue(insertText(AnnotatedString("b")))
                        assertTrue(insertText(AnnotatedString("c")))
                        assertEquals("abc", password)
                    }
                }
                PasswordForm(editExisting, password, { password = it }, {})
            }
        }

        val field = onNode(hasSetTextAction() and hasText("Password"))
        field.performSemanticsAction(SemanticsActions.InsertTextAtCursor) { insertText = it }

        mainClock.autoAdvance = false
        field.performTextInput("a")
        mainClock.advanceTimeByFrame()
        mainClock.autoAdvance = true
        waitForIdle()

        field.performTextInput("d")
        runOnIdle { assertEquals("abcd", password) }
    }

    private fun ComposeUiTest.assertReplacementAndMidtextEdits(editExisting: Boolean) {
        var password by mutableStateOf("old")
        lateinit var expectedColors: List<Color>
        setContent {
            PassmanTheme {
                expectedColors = listOf(
                    MaterialTheme.colorScheme.onSurface,
                    MaterialTheme.colorScheme.primary,
                    MaterialTheme.passmanColors.warning,
                )
                PasswordForm(editExisting, password, { password = it }, { password = "a1!" })
            }
        }

        val field = onNode(hasSetTextAction() and hasText("Password"))
        onNodeWithContentDescription("generate new password").performClick()

        val layouts = mutableListOf<TextLayoutResult>()
        field.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { assertTrue(it(layouts)) }
        val displayedText = layouts.single().layoutInput.text
        assertEquals("a1!", displayedText.text)
        assertEquals(expectedColors, displayedText.spanStyles.map { it.item.color })
        assertEquals(
            listOf(TextRange(0, 1), TextRange(1, 2), TextRange(2, 3)),
            displayedText.spanStyles.map { TextRange(it.start, it.end) },
        )

        field.performTextInputSelection(TextRange(1), relativeToOriginalText = false)
        field.performTextInput("b")
        assertEquals(TextRange(2), field.fetchSemanticsNode().config[SemanticsProperties.TextSelectionRange])
        field.performTextInput("2")
        runOnIdle { assertEquals("ab21!", password) }
    }
}

@Composable
private fun PasswordForm(
    editExisting: Boolean,
    password: String,
    onPasswordChanged: (String) -> Unit,
    onGeneratePassword: () -> Unit,
) {
    if (editExisting) {
        PassDetailsContent(
            editMode = true,
            fieldOneLabel = "Name",
            fieldOneValue = "",
            fieldTwoLabel = "Username",
            fieldTwoValue = "",
            fieldThreeLabel = "Password",
            fieldThreeValue = password,
            fieldFourLabel = "URL",
            fieldFourValue = "",
            fieldFiveLabel = "Notes",
            fieldFiveValue = "",
            buttonLabel = "Save",
            totpSeed = "",
            totpCode = null,
            customFields = emptyList(),
            createdAt = 0L,
            lastEditedAt = 0L,
            activity = emptyList(),
            isSaving = false,
            onFieldOneChanged = {},
            onFieldTwoChanged = {},
            onFieldThreeChanged = onPasswordChanged,
            onFieldFourChanged = {},
            onFieldFiveChanged = {},
            onTotpSeedChanged = {},
            onScanQrFromImage = {},
            onScanQrWithCamera = null,
            onTotpCopyClicked = {},
            onCustomFieldLabelChanged = { _, _ -> },
            onCustomFieldValueChanged = { _, _ -> },
            onCustomFieldSecretToggled = {},
            onRemoveCustomField = {},
            onAddCustomField = {},
            onCustomFieldCopyClicked = {},
            onReGenPass = onGeneratePassword,
            onSaveClicked = {},
            onUsernameCopyClicked = {},
            onPasswordCopyClicked = {},
            onEditClicked = {},
            onCancelClicked = {},
            onDeleteClicked = {},
        )
    } else {
        AddEntryContent(
            fieldOneLabel = "Name",
            fieldOneValue = "",
            fieldTwoLabel = "Username",
            fieldTwoValue = "",
            fieldThreeLabel = "Password",
            fieldThreeValue = password,
            fieldFourLabel = "URL",
            fieldFourValue = "",
            fieldFiveLabel = "Notes",
            fieldFiveValue = "",
            buttonLabel = "Save",
            totpSeed = "",
            customFields = emptyList(),
            isSaving = false,
            onFieldOneChanged = {},
            onFieldTwoChanged = {},
            onFieldThreeChanged = onPasswordChanged,
            onFieldFourChanged = {},
            onFieldFiveChanged = {},
            onTotpSeedChanged = {},
            onScanQrFromImage = {},
            onScanQrWithCamera = null,
            onCustomFieldLabelChanged = { _, _ -> },
            onCustomFieldValueChanged = { _, _ -> },
            onCustomFieldSecretToggled = {},
            onRemoveCustomField = {},
            onAddCustomField = {},
            onReGenPass = onGeneratePassword,
            onSaveClick = {},
        )
    }
}
