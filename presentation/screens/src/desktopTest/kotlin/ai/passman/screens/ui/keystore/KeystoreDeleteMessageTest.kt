package ai.passman.screens.ui.keystore

import ai.passman.screens.ui.keystore.details.keystoreDetailsDeleteMessage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class KeystoreDeleteMessageTest {

    @Test
    fun `home names the selected keystore and warns about sync`() {
        assertDeleteMessage(
            "Delete \"Work\" from this device? Sync can restore this file from another device.",
            keystoreHomeDeleteMessage(count = 1, selectedName = "Work"),
        )
    }

    @Test
    fun `home uses the singular when the keystore name is unknown`() {
        assertDeleteMessage(
            "Delete 1 keystore from this device? Sync can restore this file from another device.",
            keystoreHomeDeleteMessage(count = 1, selectedName = null),
        )
    }

    @Test
    fun `home counts the selected keystores and warns about sync`() {
        assertDeleteMessage(
            "Delete 3 keystores from this device? Sync can restore these files from another device.",
            keystoreHomeDeleteMessage(count = 3, selectedName = "Work"),
        )
    }

    @Test
    fun `details names the keystore and warns about sync`() {
        assertDeleteMessage(
            "Delete keystore \"Work\" from this device? Sync can restore this file from another device.",
            keystoreDetailsDeleteMessage(keystoreName = "Work", keyAlias = null),
        )
    }

    @Test
    fun `details warns that sync can restore the key or remove it from other devices`() {
        assertDeleteMessage(
            "Delete key \"Signing\" from this device? Sync copies whole keystore files, " +
                "so it can bring this key back, or remove it from your other devices too.",
            keystoreDetailsDeleteMessage(keystoreName = "Work", keyAlias = "Signing"),
        )
    }

    private fun assertDeleteMessage(expected: String, actual: String) {
        assertFalse(actual.contains("cannot be undone"))
        assertEquals(expected, actual)
    }
}
