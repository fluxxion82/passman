package ai.passman.screens.ui.settings

import ai.passman.design.PassmanTheme
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.PendingPairing
import ai.passman.domain.connectivity.QrPairingEvent
import ai.passman.domain.connectivity.model.PairingQrPayload
import ai.passman.domain.connectivity.model.PairingSecurity
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.viewmodel.connectivity.TrustedDevicesViewModel
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.navigation.compose.rememberNavController
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.flowOf

@OptIn(ExperimentalTestApi::class)
class TrustedDevicesScreenTest {
    private val rows = listOf(
        "12600 59424 69641",
        "41507 37281 34650",
        "55318 18799 79137",
        "21928 63358 98438",
    )
    private val legacy = TrustedDevice(name = "Laptop", fingerprint = "AA:BB", lastHost = "192.0.2.20")
    private val signed = legacy.copy(pairingSecurity = PairingSecurity.SignedHybridRequired)
    private val qrEvents = MutableSharedFlow<QrPairingEvent>(extraBufferCapacity = 1)
    private val tablet = signed.copy(name = "Tablet", fingerprint = "EE:FF")
    private val codeVerification =
        "Verified with the pairing code. Confirm only if the other device shows this card too."

    private fun replacementWarning(name: String) =
        "This replaces the saved pairing \"$name\". If this is a different device, change the name first."

    @Test
    fun `manual pairing needs all four matching rows before confirmation`() = runComposeUiTest {
        showDevices()
        onNodeWithText("Enter address manually").performScrollTo().performClick()
        onNode(hasSetTextAction()).performScrollTo().performTextInput(legacy.lastHost)
        onNodeWithText("Start pairing").performScrollTo().performClick()
        onNode(hasSetTextAction()).performScrollTo().performTextInput(legacy.name)

        onNodeWithText("This replaces the saved pairing", substring = true).assertDoesNotExist()
        onAllNodes(isToggleable()).assertCountEquals(4)
        for (row in rows) {
            onNodeWithText("Confirm pairing").assertIsNotEnabled()
            val toggle = onNode(isToggleable() and hasText(row))
            toggle.performScrollTo().assertIsOff().performClick()
            toggle.assertIsOn()
        }
        onNodeWithText("Confirm pairing").assertIsEnabled()
    }

    @Test
    fun `a code verified comparison shows the rows without checkboxes`() = runComposeUiTest {
        showDevices(verifiedViaQr = true)

        onNodeWithText(codeVerification).performScrollTo().assertIsDisplayed()
        onNodeWithText("This replaces the saved pairing", substring = true).assertDoesNotExist()
        onNodeWithText(rows.joinToString("\n")).assertExists()
        onAllNodes(isToggleable()).assertCountEquals(0)
    }

    @Test
    fun `a signed pairing opens a dialog with its four safety number rows`() = runComposeUiTest {
        showDevices(devices = listOf(signed))

        onNodeWithText("Check safety number").performScrollTo().performClick()
        onNode(isDialog()).assertExists()
        onNodeWithText("Safety number for \"Laptop\"").assertIsDisplayed()
        onNodeWithText(rows.joinToString("\n")).assertIsDisplayed()
        onNodeWithText("compare every row", substring = true).assertExists()
        onNodeWithText(
            "A new pairing allows all kinds of sync, so set Allowed sync again on both devices before syncing.",
            substring = true,
        ).assertExists()
        onNodeWithText("Close").performClick()
        onNode(isDialog()).assertDoesNotExist()
    }

    @Test
    fun `an unavailable number tells the user to pair again with a code`() = runComposeUiTest {
        showDevices(devices = listOf(signed), storedNumber = null)

        onNodeWithText("Check safety number").performScrollTo().performClick()
        onNodeWithText("Safety number for \"Laptop\"").assertIsDisplayed()
        onNodeWithText(
            "This pairing's safety number could not be worked out. Pair the device again with a code.",
        ).assertIsDisplayed()
        onNodeWithText("compare every row", substring = true).assertDoesNotExist()
    }

    @Test
    fun `a legacy pairing offers upgrade and names the device on the new code`() = runComposeUiTest {
        showDevices(devices = listOf(legacy))

        onNodeWithText("Check safety number").assertDoesNotExist()
        onNodeWithText("Upgrade pairing security").performScrollTo().performClick()
        onNodeWithText("Pairing again with \"Laptop\".", substring = true).assertIsDisplayed()
    }

    @Test
    fun `a verified re-pair warns about replacement until renamed to an unused name`() = runComposeUiTest {
        showDevices(devices = listOf(legacy))
        onNodeWithText("Upgrade pairing security").performScrollTo().performClick()
        runOnIdle {
            assertTrue(qrEvents.tryEmit(QrPairingEvent.VerifiedInbound(rows.joinToString(" "), legacy.lastHost)))
        }

        onNodeWithText(codeVerification).performScrollTo().assertIsDisplayed()
        onNodeWithText(replacementWarning("Laptop")).performScrollTo().assertIsDisplayed()
        onNode(hasSetTextAction()).performScrollTo().performTextReplacement("Tablet")

        onNode(hasSetTextAction() and hasText("Tablet")).assertExists()
        onNodeWithText("This replaces the saved pairing", substring = true).assertDoesNotExist()
    }

    @Test
    fun `a typed re-pair warns about replacement under the saved name`() = runComposeUiTest {
        showDevices(devices = listOf(legacy))
        onNodeWithText("Upgrade pairing security").performScrollTo().performClick()
        onNodeWithText("Enter address manually").performScrollTo().performClick()
        onNodeWithText("Start pairing").performScrollTo().performClick()

        onNodeWithText(replacementWarning("Laptop")).performScrollTo().assertIsDisplayed()
        onNode(hasSetTextAction()).performScrollTo().performTextReplacement(" Laptop ")
        onNodeWithText(replacementWarning("Laptop")).performScrollTo().assertIsDisplayed()
        onNodeWithText("Stop re-pairing").assertDoesNotExist()
        onNodeWithText("Cancel").assertExists()
    }

    @Test
    fun `renaming a typed re-pair to another saved device warns about that device`() = runComposeUiTest {
        showDevices(devices = listOf(legacy, tablet))
        onNodeWithText("Upgrade pairing security").performScrollTo().performClick()
        onNodeWithText("Pairing again with \"Laptop\".", substring = true).assertIsDisplayed()
        onNodeWithText("Enter address manually").performScrollTo().performClick()
        onNodeWithText("Start pairing").performScrollTo().performClick()
        onNode(hasSetTextAction()).performScrollTo().performTextReplacement("Tablet")

        onNodeWithText(replacementWarning("Tablet")).performScrollTo().assertIsDisplayed()
        onNodeWithText(replacementWarning("Laptop")).assertDoesNotExist()
    }

    @Test
    fun `stopping a manual re-pair removes the notice and leaves an empty address field`() = runComposeUiTest {
        showDevices(devices = listOf(legacy))
        onNodeWithText("Upgrade pairing security").performScrollTo().performClick()
        onNodeWithText("Enter address manually").performScrollTo().performClick()

        onNodeWithText("start pairing on both devices", substring = true).performScrollTo().assertIsDisplayed()
        onNode(hasSetTextAction() and hasText(legacy.lastHost)).assertExists()
        onNodeWithText("Stop re-pairing").performScrollTo().performClick()

        onNodeWithText("Pairing again with", substring = true).assertDoesNotExist()
        onNodeWithText("Stop re-pairing").assertDoesNotExist()
        onNode(hasSetTextAction() and hasText("")).assertExists()
        onNodeWithText("Start pairing").assertIsNotEnabled()
    }

    private fun ComposeUiTest.showDevices(
        devices: List<TrustedDevice> = emptyList(),
        verifiedViaQr: Boolean = false,
        storedNumber: String? = rows.joinToString(" "),
    ) {
        val code = PairingQrPayload(
            host = "192.0.2.10",
            port = PairingQrPayload.DEFAULT_PAIRING_PORT,
            digest = ByteArray(32),
            nonce = ByteArray(32),
        )
        val pending = PendingPairing(
            peerBundleBytes = byteArrayOf(1, 2, 3),
            safetyNumber = rows.joinToString(" "),
            peerAddress = legacy.lastHost,
            verifiedViaQr = verifiedViaQr,
        )
        val vm = TrustedDevicesViewModel(
            getTrustedDevices = mockk { coEvery { this@mockk.invoke(Unit) } returns flowOf(devices) },
            removeTrustedDevice = mockk(),
            updateTrustedDeviceOps = mockk(),
            getOwnFingerprint = mockk { coEvery { this@mockk.invoke(Unit) } returns Outcome.Success("CC:DD") },
            getIpAddress = mockk { coEvery { this@mockk.invoke(Unit) } returns code.host },
            getLocalAddresses = mockk { coEvery { this@mockk.invoke(Unit) } returns emptyList() },
            beginDevicePairing = mockk { coEvery { this@mockk.invoke(any()) } returns Outcome.Success(pending) },
            confirmDevicePairing = mockk(),
            cancelDevicePairing = mockk(relaxed = true),
            startPairingServer = mockk(relaxed = true),
            stopPairingServer = mockk(relaxed = true),
            generatePairingQrPayload = mockk { coEvery { this@mockk.invoke(any()) } returns Outcome.Success(code) },
            dismissPairingQr = mockk(relaxed = true),
            observeQrPairingEvents = mockk { coEvery { this@mockk.invoke(Unit) } returns qrEvents },
            getArmedQrPairing = mockk {
                coEvery { this@mockk.invoke(Unit) } returns pending.takeIf { verifiedViaQr }
            },
            getStoredSafetyNumber = mockk { coEvery { this@mockk.invoke(signed) } returns storedNumber },
            copyToClipboard = mockk(),
        )
        setContent {
            PassmanTheme { TrustedDevicesScreen(rememberNavController(), vm) }
        }
    }
}
