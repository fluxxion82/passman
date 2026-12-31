package ai.passman.platform.connectivity

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.BeginDevicePairing
import ai.passman.domain.connectivity.PendingPairingState
import ai.passman.domain.connectivity.model.DeviceIdentityBundle
import ai.passman.domain.connectivity.model.PairingQrPayload
import ai.passman.platform.connectivity.ManualPairingTest.FakeFingerprintService
import ai.passman.platform.connectivity.ManualPairingTest.SwitchableUser
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

class SafetyNumberVectorsTest {
    private val bundle1 = bundle(byteArrayOf(0x01, 0x02, 0x03), 0x31, 0x61, 0x1u)
    private val bundle2 = bundle(byteArrayOf(0x10, 0x20, 0x30), 0x41, 0x52, 0x80000005u)
    private val qr = PairingQrPayload(
        host = "192.0.2.1",
        port = 2324,
        digest = bundle2.digest(::sha256),
        nonce = ByteArray(32) { it.toByte() },
    )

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

    // Frozen wire forms for compatibility with 1.0.6 and 1.0.7.
    @Test
    fun `bundle JSON matches the released wire format`() {
        val first = Json.encodeToString(bundle1).encodeToByteArray()
        val second = Json.encodeToString(bundle2).encodeToByteArray()

        assertEquals(9_587, first.size)
        assertEquals("bbd24ba71e90e97d93b8c0998c677e9b794c83a2a0ca08d4093449c7030fd720", sha256(first).toHexString())
        assertEquals(9_599, second.size)
        assertEquals("8758134da5cce9d9138f719f04b8ea8d3ac23fd178e1c43a5b967cca39644b7a", sha256(second).toHexString())
    }

    @Test
    fun `begin pairing sends the frozen QR proof`() = runBlocking {
        val fingerprints = FakeFingerprintService(bundle1, bundle2)
        val begin = BeginDevicePairing(fingerprints, PendingPairingState(), SwitchableUser("alice"))

        assertIs<Outcome.Success<*>>(begin(BeginDevicePairing.Parameters(qr.host, qr.port, qr)))
        assertEquals("1WNu__XqgwR7osSspfLYmg6k5fteal66KPp25fHFG0Y", fingerprints.pushedProof)
    }

    @Test
    fun `pairing QR matches the released wire format`() {
        assertEquals(
            "passman-pair:v1?host=192.0.2.1&port=2324" +
                "&digest=bQvemQ4xh82wPF8vRwiQSE1AvvnOkiMUMbP5khpXJK0&nonce=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            qr.encode(),
        )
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
