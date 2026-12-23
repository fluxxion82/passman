package ai.passman.platform.prefs

import java.nio.file.Files
import java.util.prefs.Preferences
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class InMemoryPreferencesTest {

    @Test
    fun `roots do not share values or children`() {
        val first = InMemoryPreferences()
        val second = InMemoryPreferences()
        first.put("key", "first")
        first.node("child").put("key", "nested")

        assertNull(second.get("key", null))
        assertFalse(second.nodeExists("child"))
        assertTrue(second.childrenNames().isEmpty())
        assertEquals(listOf("child"), first.childrenNames().toList())

        second.put("key", "second")
        second.node("child").put("key", "other")
        assertEquals("first", first.get("key", null))
        assertEquals("nested", first.node("child").get("key", null))
    }

    @Test
    fun `the JDK rejects keys and values over its limits`() {
        val root = InMemoryPreferences()

        assertFailsWith<IllegalArgumentException> {
            root.put("k".repeat(Preferences.MAX_KEY_LENGTH + 1), "value")
        }
        assertFailsWith<IllegalArgumentException> {
            root.put("key", "v".repeat(Preferences.MAX_VALUE_LENGTH + 1))
        }
    }

    @Test
    fun `a removed child starts empty when recreated`() {
        val root = InMemoryPreferences()
        val child = root.node("child")
        child.put("key", "value")
        child.node("nested")

        child.removeNode()

        assertFalse(root.nodeExists("child"))
        val recreated = root.node("child")
        assertTrue(recreated.keys().isEmpty())
        assertTrue(recreated.childrenNames().isEmpty())
    }

    @Test
    fun `migrations with different keys read only their own values`() {
        val firstKey = SecretKeySpec(ByteArray(32) { 1 }, "AES")
        val secondKey = SecretKeySpec(ByteArray(32) { 2 }, "AES")
        val first = InMemoryPreferences()
        val second = InMemoryPreferences()
        val directory = Files.createTempDirectory("passman-migrations-").toFile()
        try {
            EncryptedPreferences(firstKey, first).put("key", "first")
            EncryptedPreferences(secondKey, second).put("key", "second")

            migrateLegacyFlatNode(first, directory.resolve("first/prefs"))
            migrateLegacyFlatNode(second, directory.resolve("second/prefs"))

            val firstVault = first.node("user_vault")
            val secondVault = second.node("user_vault")
            assertEquals("first", encryptedSettings(firstKey, firstVault).getStringOrNull("key"))
            assertEquals("second", encryptedSettings(secondKey, secondVault).getStringOrNull("key"))
            assertNull(encryptedSettings(secondKey, firstVault).getStringOrNull("key"))
            assertNull(encryptedSettings(firstKey, secondVault).getStringOrNull("key"))
        } finally {
            directory.deleteRecursively()
        }
    }
}
