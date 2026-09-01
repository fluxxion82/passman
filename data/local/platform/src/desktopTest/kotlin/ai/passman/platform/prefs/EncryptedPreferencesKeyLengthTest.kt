package ai.passman.platform.prefs

import java.util.prefs.Preferences
import javax.crypto.KeyGenerator
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Keys long enough to overflow the `java.util.prefs` cap, which is shorter than it looks.
 *
 * Encrypting a key name grows it — `Base64(12-byte IV + name + 16-byte tag)` — so the 80-character
 * limit leaves room for 32 characters of original name. Every store here builds keys by
 * concatenation (`wrapped_<username>`, `state.<alias>`), so ordinary input crosses that line and
 * the write threw `IllegalArgumentException: Key too long`. That is how desktop biometric unlock
 * came to fail for every username of two characters or more, reported to the user as "biometric
 * unlock isn't available on this device".
 *
 * The delegate is a real `Preferences` node rather than a fake, because the cap being tested is the
 * delegate's and a fake would simply not have it.
 */
class EncryptedPreferencesKeyLengthTest {

    private val node: Preferences = Preferences.userRoot().node("ai.passman.test.keylength")
    private val prefs = EncryptedPreferences(
        secretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey(),
        delegate = node,
    )

    @AfterTest
    fun tearDown() {
        runCatching { node.removeNode() }
    }

    /** The exact key that broke, at the length that broke it. */
    @Test
    fun `a key past the cap round-trips`() {
        val key = "state.passman.biometric-unlock.fluxxion@gmail.com"
        assertTrue(key.length > 32, "this test is pointless unless the key overflows: ${key.length}")

        prefs.put(key, "sealed-state")

        assertEquals("sealed-state", prefs.get(key, null))
    }

    /** The delegate really does refuse the name this key used to be stored under. */
    @Test
    fun `the encrypted form of that key would not fit`() {
        val encryptedLength = kotlin.io.encoding.Base64.encode(
            ByteArray(12 + "state.passman.biometric-unlock.fluxxion@gmail.com".length + 16),
        ).length
        assertTrue(encryptedLength > Preferences.MAX_KEY_LENGTH)

        assertFailsWith<IllegalArgumentException> { node.put("k".repeat(encryptedLength), "x") }
    }

    /** Same name, same entry — a digest that varied per call would strand every write. */
    @Test
    fun `a key past the cap resolves to the same entry every time`() {
        val key = "state.passman.biometric-unlock.a-long-account-name@example.com"

        prefs.put(key, "first")
        prefs.put(key, "second")

        assertEquals("second", prefs.get(key, null))
        assertEquals(1, node.keys().size, "a re-write must replace the entry, not add one")
    }

    /** Removal has to hit the same name the write chose, or the entry outlives its owner. */
    @Test
    fun `a key past the cap can be removed`() {
        val key = "state.passman.biometric-unlock.fluxxion@gmail.com"
        prefs.put(key, "sealed-state")

        prefs.remove(key)

        assertNull(prefs.get(key, null))
        assertEquals(0, node.keys().size)
    }

    /** Two long keys must not collide onto one entry just because both overflow. */
    @Test
    fun `two keys past the cap stay distinct`() {
        prefs.put("state.passman.biometric-unlock.alice@example.com", "alice-state")
        prefs.put("state.passman.biometric-unlock.bob@example.com", "bob-state")

        assertEquals("alice-state", prefs.get("state.passman.biometric-unlock.alice@example.com", null))
        assertEquals("bob-state", prefs.get("state.passman.biometric-unlock.bob@example.com", null))
    }

    /** Short keys keep their previous stored name, or every existing install loses its data. */
    @Test
    fun `a key within the cap is still stored encrypted`() {
        prefs.put("wrapped_fluxxion", "blob")

        val stored = node.keys().single()
        assertTrue(
            !stored.startsWith("#h#"),
            "a key that fits must keep the ciphertext form it has always had: $stored",
        )
        assertEquals("blob", prefs.get("wrapped_fluxxion", null))
    }

    /** One undecryptable name must not take the enumeration of every other key with it. */
    @Test
    fun `enumerating keys tolerates a digested one`() {
        prefs.put("wrapped_fluxxion", "blob")
        prefs.put("state.passman.biometric-unlock.fluxxion@gmail.com", "sealed-state")

        val names = prefs.keys()

        assertEquals(2, names.size)
        assertTrue(names.contains("wrapped_fluxxion"), "the short key must still read back: ${names.toList()}")
        assertTrue(names.contains(null), "the digested key cannot invert and must surface as null")
    }

    /** A value over the chunk limit is stored across `<key>#n` entries — those overflow too. */
    @Test
    fun `a long value under a long key round-trips through chunking`() {
        val key = "state.passman.biometric-unlock.fluxxion@gmail.com"
        val value = "x".repeat(20_000)

        prefs.put(key, value)

        assertEquals(value, prefs.get(key, null))
    }
}
