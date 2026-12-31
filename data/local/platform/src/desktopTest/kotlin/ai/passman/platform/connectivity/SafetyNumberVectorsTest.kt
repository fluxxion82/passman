package ai.passman.platform.connectivity

import ai.passman.domain.connectivity.model.DeviceIdentityBundle
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

class SafetyNumberVectorsTest {
    private val bundle1 = bundle(byteArrayOf(0x01, 0x02, 0x03), 0x31, 0x61, 0x1u)
    private val bundle2 = bundle(byteArrayOf(0x10, 0x20, 0x30), 0x41, 0x52, 0x80000005u)

    @Test
    fun `identity digests match the wire vectors and JSON preserves the identity`() {
        assertEquals(
            "90ee010e2c15b32f8e4b8168996db31a2d60f1a4211636ccc2aef83b715ed2e7",
            bundle1.digest(::sha256).toHexString(),
        )
        assertEquals(
            "6d0bde990e3187cdb03c5f2f470890484d40bef9ce92231431b3f9921a5724ad",
            bundle2.digest(::sha256).toHexString(),
        )

        val decodedBundle1 = Json.decodeFromString<DeviceIdentityBundle>(Json.encodeToString(bundle1))
        assertContentEquals(bundle1.canonicalEncoding(), decodedBundle1.canonicalEncoding())
    }

    @Test
    fun `SHA256 produces the v2 safety halves and the same number in both orders`() {
        val half1 = "55318 18799 79137 21928 63358 98438"
        val half2 = "12600 59424 69641 41507 37281 34650"
        val number = "$half2 $half1"

        assertEquals("$half1 $half1", bundle1.safetyNumber(bundle1, ::sha256))
        assertEquals("$half2 $half2", bundle2.safetyNumber(bundle2, ::sha256))
        assertEquals(number, bundle1.safetyNumber(bundle2, ::sha256))
        assertEquals(number, bundle2.safetyNumber(bundle1, ::sha256))
    }

    private fun bundle(
        rsaSpki: ByteArray,
        hybridFill: Byte,
        mldsaFill: Byte,
        capabilityBits: UInt,
    ): DeviceIdentityBundle = DeviceIdentityBundle(
        rsaSpki = rsaSpki,
        hybridPublicKey = ByteArray(1_218) { hybridFill }.also {
            it[32] = 0x04
            it[33] = 0xA0.toByte()
        },
        mldsaPublicKey = ByteArray(1_952) { mldsaFill },
        capabilityBits = capabilityBits,
    )

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
}
