package ai.passman.domain.connectivity

import ai.passman.domain.connectivity.model.SafetyNumber
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class SafetyNumberTest {
    @Test
    fun `hashes the domain and identity digest separately for each half`() {
        val domain = "passman-device-safety-half-v2".encodeToByteArray()
        val first = ByteArray(32) { it.toByte() }
        val second = ByteArray(32) { (it + 32).toByte() }
        val inputs = mutableListOf<List<Byte>>()

        SafetyNumber.between(first, second) { input ->
            inputs += input.toList()
            ByteArray(32)
        }

        assertEquals(2, inputs.size)
        assertEquals(setOf((domain + first).toList(), (domain + second).toList()), inputs.toSet())
    }

    @Test
    fun `groups are unsigned big endian values reduced modulo 100000 and padded`() {
        val hash = byteArrayOf(
            0x00, 0x00, 0x00, 0x00, 0x07,
            0x80.toByte(), 0x01, 0x23, 0x45, 0x67,
            0x00, 0x00, 0x01, 0x86.toByte(), 0xA0.toByte(),
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(),
            0x01, 0x02, 0x03, 0x04, 0x05,
            0x00, 0x00, 0x00, 0x00, 0x09,
            0x55, 0x66,
        )
        val half = "00007 02631 00000 27775 19365 00009"

        assertEquals("$half $half", SafetyNumber.between(ByteArray(32), ByteArray(32)) { hash })
    }

    @Test
    fun `the last two hash bytes do not affect the number`() {
        val first = ByteArray(32)
        val second = ByteArray(32) { 1 }
        val number = SafetyNumber.between(first, second, ::testHash)

        for (index in 30..31) {
            val changed = SafetyNumber.between(first, second) { input ->
                testHash(input).also { hash ->
                    hash[index] = hash[index].toInt().inv().toByte()
                }
            }
            assertEquals(number, changed, "hash byte $index")
        }
    }

    @Test
    fun `both devices get the same number`() {
        val first = ByteArray(32) { it.toByte() }
        val second = ByteArray(32) { (it + 32).toByte() }

        assertEquals(
            SafetyNumber.between(first, second, ::testHash),
            SafetyNumber.between(second, first, ::testHash),
        )
    }

    @Test
    fun `one device keeps the same complete half across different peers`() {
        val fixed = ByteArray(32) { (255 - it).toByte() }
        val fixedHalf = SafetyNumber.between(fixed, fixed, ::testHash).split(' ').take(6)

        repeat(50) { index ->
            val peer = ByteArray(32) { (index + it).toByte() }
            val groups = SafetyNumber.between(fixed, peer, ::testHash).split(' ')

            assertEquals(12, groups.size)
            assertTrue(groups.take(6) == fixedHalf || groups.takeLast(6) == fixedHalf, "fixed half for peer $index")
        }
    }

    @Test
    fun `both identity digests must be 32 bytes`() {
        assertFailsWith<IllegalArgumentException> {
            SafetyNumber.between(ByteArray(31), ByteArray(32), ::testHash)
        }
        assertFailsWith<IllegalArgumentException> {
            SafetyNumber.between(ByteArray(32), ByteArray(33), ::testHash)
        }
    }

    @Test
    fun `rows preserve the number in four lines of three groups`() {
        val number = "00001 00002 00003 00004 00005 00006 00007 00008 00009 00010 00011 00012"

        val rows = SafetyNumber.rows(number)

        assertEquals(4, SafetyNumber.ROWS)
        assertEquals(
            listOf("00001 00002 00003", "00004 00005 00006", "00007 00008 00009", "00010 00011 00012"),
            rows,
        )
        assertEquals(number, rows.joinToString(" "))
    }

    private fun testHash(input: ByteArray): ByteArray {
        // Seed from every input byte so changes anywhere in the digest spread across the groups.
        val seed = input.fold(0x811C9DC5u) { state, byte ->
            (state xor byte.toUByte().toUInt()) * 0x01000193u
        }
        return Random(seed.toInt()).nextBytes(32)
    }
}
