package ai.passman.platform.prefs

import com.russhwolf.settings.PreferencesSettings
import java.util.prefs.Preferences
import javax.crypto.KeyGenerator
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Reads must address an entry by name, not by scanning the names that happen to decrypt.
 *
 * `PreferencesSettings` answers `getStringOrNull` and `hasKey` with `key in delegate.keys()`. Over
 * an encrypted store that decrypts every key name on every read; over one holding a key too long to
 * store encrypted it is simply wrong, because a digested name cannot decrypt and so is never in
 * that list. The entry reads back as absent however well it was written — which is how desktop
 * biometric unlock came to enrol successfully and then declare itself invalidated at the next
 * logout, having written a biometric-state snapshot it could not read.
 *
 * Each test pairs the two adapters over one store, because the point is not that the new one works
 * but that the old one does not.
 */
class EncryptedPreferencesSettingsTest {

    private val node: Preferences = Preferences.userRoot().node("ai.passman.test.settings")
    private val masterKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val prefs = EncryptedPreferences(secretKey = masterKey, delegate = node)
    private val settings = encryptedSettings(masterKey, node)
    private val stock = PreferencesSettings(prefs)

    /** The real key, at the real length. */
    private val digestedKey = "state.passman.biometric-unlock.fluxxion@gmail.com"
    private val shortKey = "wrapped_fluxxion"

    @AfterTest
    fun tearDown() {
        runCatching { node.removeNode() }
    }

    @Test
    fun `a digested key reads back what was written`() {
        settings.putString(digestedKey, "sealed-state")

        assertEquals("sealed-state", settings.getStringOrNull(digestedKey))
    }

    /** The failure this class exists for. Without it the value above is invisible. */
    @Test
    fun `the stock adapter cannot read a digested key`() {
        settings.putString(digestedKey, "sealed-state")

        assertNull(
            stock.getStringOrNull(digestedKey),
            "if this ever passes, the digest is invertible and this class is unnecessary",
        )
    }

    @Test
    fun `a digested key is present`() {
        settings.putString(digestedKey, "sealed-state")

        assertTrue(settings.hasKey(digestedKey))
        assertFalse(stock.hasKey(digestedKey), "the stock adapter misses it, which is the bug")
    }

    @Test
    fun `a removed digested key is absent again`() {
        settings.putString(digestedKey, "sealed-state")

        settings.remove(digestedKey)

        assertNull(settings.getStringOrNull(digestedKey))
        assertFalse(settings.hasKey(digestedKey))
    }

    @Test
    fun `an unwritten key is absent rather than empty`() {
        assertNull(settings.getStringOrNull(digestedKey))
        assertFalse(settings.hasKey(digestedKey))
    }

    /** Short keys must behave exactly as they did, or every existing install changes underfoot. */
    @Test
    fun `a key within the cap reads the same through either adapter`() {
        settings.putString(shortKey, "blob")

        assertEquals("blob", settings.getStringOrNull(shortKey))
        assertEquals("blob", stock.getStringOrNull(shortKey))
        assertTrue(settings.hasKey(shortKey))
    }

    /** Typed accessors go through the same lookup and must convert the same way. */
    @Test
    fun `typed accessors read a digested key`() {
        settings.putInt("$digestedKey.count", 7)
        settings.putBoolean("$digestedKey.flag", true)
        settings.putLong("$digestedKey.stamp", 1_724_000_000_000L)

        assertEquals(7, settings.getIntOrNull("$digestedKey.count"))
        assertEquals(true, settings.getBooleanOrNull("$digestedKey.flag"))
        assertEquals(1_724_000_000_000L, settings.getLongOrNull("$digestedKey.stamp"))
    }

    /** Enumeration is honest about what it cannot name, rather than throwing or inventing. */
    @Test
    fun `keys lists the readable names and omits the digested one`() {
        settings.putString(shortKey, "blob")
        settings.putString(digestedKey, "sealed-state")

        assertEquals(setOf(shortKey), settings.keys)
        assertEquals(2, settings.size, "size counts what is stored, including what it cannot name")
    }
}
