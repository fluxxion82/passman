package ai.passman.design.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PickedFileNameTest {

    @Test
    fun keepsTheNameTheImportersWillReuse() {
        assertEquals("alice.pfx", safePickedName("alice.pfx"))
        assertEquals("key_secret_ring.asc", safePickedName("key_secret_ring.asc"))
    }

    @Test
    fun aTraversalCollapsesToItsLeaf() {
        assertEquals("keyring.pmk", safePickedName("../files/keyring.pmk"))
        assertEquals("keyring.pmk", safePickedName("..\\..\\files\\keyring.pmk"))
        assertEquals("keyring.pmk", safePickedName("/data/data/ai.passman.android/files/keyring.pmk"))
    }

    @Test
    fun namesThatSanitiseAwayFallBack() {
        listOf(null, "", "   ", "..", "...", "/", "..\\", ".. /").forEach {
            assertEquals("picked", safePickedName(it), "input: $it")
        }
    }

    @Test
    fun theLengthCapIsCountedInBytes() {
        val name = safePickedName("é".repeat(400) + ".asc")

        assertTrue(name.toByteArray().size <= 200, "encoded length: ${name.toByteArray().size}")
        assertTrue(name.isNotBlank())
    }

    @Test
    fun surrogatesAreDroppedSoTheByteCapCannotSplitACharacter() {
        // takeBytes charges every non-ASCII character at most three bytes, which is only true while
        // the filter drops surrogates. Widen the filter and this fails before the cap corrupts a name.
        assertEquals("notes.txt", safePickedName("\ud83d\udd10notes.txt"))

        val capped = safePickedName("\u4e2d".repeat(400) + ".asc")

        assertTrue(capped.none { it.isSurrogate() }, "capped: $capped")
        assertEquals(capped, String(capped.toByteArray(), Charsets.UTF_8))
    }

    @Test
    fun theCapLeavesRoomForTheLongestCryptSuffix() {
        val name = safePickedName("\u4e2d".repeat(400) + ".asc")

        assertTrue((name + "_encrypted_signed.asc").toByteArray().size < 255)
    }
}
