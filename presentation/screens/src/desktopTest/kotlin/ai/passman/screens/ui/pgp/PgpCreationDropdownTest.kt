package ai.passman.screens.ui.pgp

import ai.passman.design.pgp.AddPgpKeyContent
import ai.passman.design.pgp.AddSubKeyContent
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.domain.pgp.model.PgpKeyPair
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.v2.runComposeUiTest
import io.mockk.every
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertEquals

@OptIn(ExperimentalTestApi::class)
class PgpCreationDropdownTest {
    @Test
    fun `a quick Algorithm tap selects an algorithm for a new key pair`() = runComposeUiTest {
        val selections = mutableListOf<PgpKeyAlgorithm>()
        showCreateKey(onAlgorithmSelected = { selections.add(it) })

        quickTap("Algorithm")
        onNodeWithText("ECDSA and ECDH").assertIsDisplayed().performClick()
        runOnIdle { assertEquals(listOf(PgpKeyAlgorithm.ECDSA_ECDH), selections) }
    }

    @Test
    fun `a quick Length tap selects a length for a new key pair`() = runComposeUiTest {
        val selections = mutableListOf<String>()
        showCreateKey(onLengthSelected = { selections.add(it) })

        quickTap("Length")
        onNodeWithText("3072").assertIsDisplayed().performClick()
        runOnIdle { assertEquals(listOf("3072"), selections) }
    }

    @Test
    fun `a held Algorithm press leaves the new key pair menu open after release`() = runComposeUiTest {
        showCreateKey()

        holdAndRelease("Algorithm", "ECDSA and ECDH")
    }

    @Test
    fun `a held Length press leaves the new key pair menu open after release`() = runComposeUiTest {
        showCreateKey()

        holdAndRelease("Length", "3072")
    }

    @Test
    fun `a quick Algorithm tap selects an algorithm for a new subkey`() = runComposeUiTest {
        val selections = mutableListOf<PgpKeyAlgorithm>()
        showAddSubkey(onAlgorithmSelected = { selections.add(it) })

        quickTap("Algorithm")
        onNodeWithText("RSA (sign only)").assertIsDisplayed().performClick()
        runOnIdle { assertEquals(listOf(PgpKeyAlgorithm.RSA_SIGN), selections) }
    }

    @Test
    fun `a quick Length tap selects a length for a new subkey`() = runComposeUiTest {
        val selections = mutableListOf<String>()
        showAddSubkey(onLengthSelected = { selections.add(it) })

        quickTap("Length")
        onNodeWithText("3072").assertIsDisplayed().performClick()
        runOnIdle { assertEquals(listOf("3072"), selections) }
    }

    @Test
    fun `a held Algorithm press leaves the new subkey menu open after release`() = runComposeUiTest {
        showAddSubkey()

        holdAndRelease("Algorithm", "RSA (sign only)")
    }

    @Test
    fun `a held Length press leaves the new subkey menu open after release`() = runComposeUiTest {
        showAddSubkey()

        holdAndRelease("Length", "3072")
    }

    private fun ComposeUiTest.quickTap(label: String) {
        mainClock.autoAdvance = false
        try {
            onNodeWithText(label).performTouchInput {
                down(center)
                up()
            }
        } finally {
            mainClock.autoAdvance = true
        }
    }

    private fun ComposeUiTest.holdAndRelease(label: String, item: String) {
        val field = onNodeWithText(label)
        val option = onNodeWithText(item)
        mainClock.autoAdvance = false
        try {
            field.performTouchInput { down(center) }
            repeat(8) {
                mainClock.advanceTimeByFrame()
                option.assertDoesNotExist()
            }
            field.performTouchInput { up() }
        } finally {
            mainClock.autoAdvance = true
        }
        option.assertIsDisplayed()
    }

    private fun ComposeUiTest.showCreateKey(
        onAlgorithmSelected: (PgpKeyAlgorithm) -> Unit = {},
        onLengthSelected: (String) -> Unit = {},
    ) {
        setContent {
            AddPgpKeyContent(
                algorithmItems = listOf(PgpKeyAlgorithm.RSA_ENCRYPT, PgpKeyAlgorithm.ECDSA_ECDH),
                currentAlgorithm = PgpKeyAlgorithm.RSA_ENCRYPT,
                lengthItems = lengths,
                currentLength = lengths.first(),
                currentExpiryDate = "",
                name = "",
                email = "",
                password = "",
                isExpirationChecked = false,
                isSavePassToListChecked = false,
                isLoading = false,
                creationBlocked = false,
                onExpirationChecked = {},
                onNameChanged = {},
                onEmailChange = {},
                onPasswordChange = {},
                onAlgorithmSelected = onAlgorithmSelected,
                onLengthSelected = onLengthSelected,
                onDateSelected = {},
                onReGenPass = {},
                onSavePasswordChecked = {},
                onCreateClick = {},
            )
        }
        waitForIdle()
    }

    private fun ComposeUiTest.showAddSubkey(
        onAlgorithmSelected: (PgpKeyAlgorithm) -> Unit = {},
        onLengthSelected: (String) -> Unit = {},
    ) {
        val keyPair = mockk<PgpKeyPair>(relaxed = true)
        every { keyPair.publicKey.keyId } returns 42L
        setContent {
            AddSubKeyContent(
                keyPair = keyPair,
                algorithmItems = listOf(PgpKeyAlgorithm.RSA_SIGN, PgpKeyAlgorithm.RSA_ENCRYPT),
                currentAlgorithm = PgpKeyAlgorithm.RSA_ENCRYPT,
                lengthItems = lengths,
                currentLength = lengths.first(),
                currentExpiryDate = "",
                password = "",
                isExpirationEnabled = false,
                isLoading = false,
                onExpirationChecked = {},
                onPasswordChange = {},
                onAlgorithmSelected = onAlgorithmSelected,
                onLengthSelected = onLengthSelected,
                onDateSelected = {},
                onCreateClick = {},
            )
        }
        waitForIdle()
    }

    private val lengths = listOf("4096", "3072")
}
