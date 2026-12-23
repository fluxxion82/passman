package ai.passman.screens.ui.keystore

import ai.passman.screens.ui.keystore.details.keystoreDetailsDeleteMessage
import kotlin.test.Test
import kotlin.test.assertEquals

class KeystoreDeleteMessageTest {

    @Test
    fun `home names the selected keystore and warns about sync`() {
        assertEquals(
            "Delete \"Work\"? This cannot be undone. Sync can restore this file from another device.",
            keystoreHomeDeleteMessage(count = 1, selectedName = "Work"),
        )
    }

    @Test
    fun `home counts the selected keystores and warns about sync`() {
        assertEquals(
            "Delete 3 keystores? This cannot be undone. Sync can restore these files from another device.",
            keystoreHomeDeleteMessage(count = 3, selectedName = "Work"),
        )
    }

    @Test
    fun `details names the keystore and warns about sync`() {
        assertEquals(
            "Delete keystore \"Work\"? This cannot be undone. Sync can restore this file from another device.",
            keystoreDetailsDeleteMessage(keystoreName = "Work", keyAlias = null),
        )
    }

    @Test
    fun `details names the key and warns about sync`() {
        assertEquals(
            "Delete key \"Signing\"? This cannot be undone. Sync can restore this file from another device.",
            keystoreDetailsDeleteMessage(keystoreName = "Work", keyAlias = "Signing"),
        )
    }
}
