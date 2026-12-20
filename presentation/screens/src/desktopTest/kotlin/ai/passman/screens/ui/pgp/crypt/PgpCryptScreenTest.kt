package ai.passman.screens.ui.pgp.crypt

import ai.passman.design.crypt.CryptoToolContent
import ai.passman.design.crypt.model.ToolSet
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.click
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.compose.ui.unit.dp
import kotlin.test.Test
import kotlin.test.assertEquals

@OptIn(ExperimentalTestApi::class)
class PgpCryptScreenTest {
    @Test
    fun `a quick tap can select the second key even when labels match`() = runComposeUiTest {
        var selected = -1
        setContent {
            TestForm(signerLabels = listOf("Alex", "Alex"), onSigningKeySelected = { selected = it })
        }

        onNodeWithText("Sign with").performTouchInput { click() }
        onAllNodesWithText("Alex")[1].performClick()
        runOnIdle { assertEquals(1, selected) }
        onNodeWithText("Alex").assertDoesNotExist()
    }

    @Test
    fun `revealing a password never reveals the next signer's password`() = runComposeUiTest {
        val selected = mutableStateOf(0)
        val password = mutableStateOf("")
        setContent {
            TestForm(
                selected = selected.value,
                password = password.value,
                onUseSavedPassword = { password.value = "test saved password" },
            )
        }
        onNodeWithText("Passphrase for Alex • A").assertExists()
        onNodeWithContentDescription("Show passphrase").performClick()
        onNodeWithContentDescription("Hide passphrase").assertExists()
        runOnIdle { selected.value = 1 }
        onNodeWithText("Use saved password").performClick()
        onNodeWithContentDescription("Show passphrase").assertExists()
        val field = onNodeWithText("Passphrase for Alex • B").fetchSemanticsNode()
        assertEquals("•".repeat("test saved password".length), field.config[SemanticsProperties.EditableText].text)
        onNodeWithText("RSA").assertDoesNotExist()
    }

    @Test
    fun `no selected signer blocks both the button and keyboard submission`() = runComposeUiTest {
        var submissions = 0
        setContent { TestForm(onExecute = { submissions++ }) }

        onNodeWithText("Encrypt & sign").assertIsNotEnabled()
        onNodeWithText("Passphrase").performClick().performKeyInput { pressKey(Key.Enter) }
        runOnIdle { assertEquals(0, submissions) }
    }

    @Test
    fun `when the last signer disappears the checkbox remains usable to opt out`() = runComposeUiTest {
        val action = mutableStateOf(CryptAction.ENCRYPT_AND_SIGN)
        setContent {
            TestForm(
                action = action.value,
                signerLabels = emptyList(),
                availableActions = listOf(CryptAction.ENCRYPT, CryptAction.VERIFY),
                onActionSelected = { action.value = it },
            )
        }
        onNodeWithText("Encrypt & sign").assertIsNotEnabled()
        onNode(isToggleable()).performClick()
        runOnIdle { assertEquals(CryptAction.ENCRYPT, action.value) }
    }

    @Test
    fun `compact windows keep an unchecked signature notice visible above long output`() = runComposeUiTest {
        val output = mutableStateOf("")
        val notice = "Signature present, not verified."
        setContent {
            Box(Modifier.height(280.dp)) {
                TestForm(
                    action = CryptAction.DECRYPT,
                    output = output.value,
                    notice = notice.takeIf { output.value.isNotEmpty() },
                )
            }
        }
        runOnIdle { output.value = "message\n".repeat(80) }
        waitForIdle()
        onNodeWithText(notice).assertIsDisplayed()
    }

    @Composable
    private fun TestForm(
        selected: Int = -1,
        signerLabels: List<String> = listOf("Alex • A", "Alex • B"),
        availableActions: List<CryptAction> = CryptAction.entries.toList(),
        onActionSelected: (CryptAction) -> Unit = {},
        onSigningKeySelected: (Int) -> Unit = {},
        action: CryptAction = CryptAction.ENCRYPT_AND_SIGN,
        output: String = "",
        notice: String? = null,
        password: String = "",
        onUseSavedPassword: (() -> Unit)? = null,
        onExecute: () -> Unit = {},
    ) {
        CryptoToolContent(
            toolSet = ToolSet.PGP,
            action = action,
            keyAlgorithm = KeystoreKeyAlgorithm.RSA,
            isFileTarget = false,
            keyName = "recipient",
            keyAlias = "recipient.asc",
            userIds = emptyList(),
            useSalt = false,
            saltIv = "",
            password = password,
            selectedUserId = "",
            filePath = "",
            inputData = "",
            inputSignatureData = "",
            outputData = output,
            outputNotice = notice,
            isLoading = false,
            isError = false,
            onUserIdSelected = {},
            onFilePathSelected = {},
            onTextChanged = {},
            onInputSignatureChanged = {},
            regenSalt = {},
            onSaltIvChanged = {},
            onSaltIvChecked = {},
            onPasswordChanged = {},
            onExecuteAction = onExecute,
            onCopyClicked = {},
            signingKeyLabels = signerLabels,
            onSigningKeySelected = onSigningKeySelected,
            availableActions = availableActions,
            onActionSelected = onActionSelected,
            selectedSigningKeyIndex = selected,
            selectedSignerFingerprint = listOf("A", "B").getOrNull(selected),
            actionEnabled = action != CryptAction.ENCRYPT_AND_SIGN || selected >= 0,
            onUseSavedPassword = onUseSavedPassword,
        )
    }
}
