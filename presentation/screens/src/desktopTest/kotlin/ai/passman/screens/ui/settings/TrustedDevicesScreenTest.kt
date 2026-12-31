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
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.navigation.compose.rememberNavController
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.Test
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

    @Test
    fun `manual pairing needs all four matching rows before confirmation`() = runComposeUiTest {
        showDevices()
        onNodeWithText("Enter address manually").performScrollTo().performClick()
        onNode(hasSetTextAction()).performScrollTo().performTextInput(legacy.lastHost)
        onNodeWithText("Start pairing").performScrollTo().performClick()
        onNode(hasSetTextAction()).performScrollTo().performTextInput(legacy.name)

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

        onNodeWithText("Verified via QR", substring = true).performScrollTo().assertIsDisplayed()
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
            observeQrPairingEvents = mockk {
                coEvery { this@mockk.invoke(Unit) } returns MutableSharedFlow<QrPairingEvent>()
            },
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
