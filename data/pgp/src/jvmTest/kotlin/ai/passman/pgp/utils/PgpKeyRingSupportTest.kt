package ai.passman.pgp.utils

import ai.passman.pgp.bundled.BundledDeveloperKey
import org.bouncycastle.bcpg.BCPGOutputStream
import org.bouncycastle.bcpg.PacketTags
import org.bouncycastle.bcpg.PaddingPacket
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPairGeneratorProvider
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Passman retains an explicit allowlist even if a newer provider parses additional algorithms.
 * Use a private algorithm ID to exercise the case where the provider silently drops a subkey.
 */
class PgpKeyRingSupportTest {

    @Test
    fun `framing between rings leaves both primaries visible to deletion`() {
        val ring = developerRingBytes()
        val marker = byteArrayOf(0xca.toByte(), 3) + "PGP".toByteArray()
        val inventory = inspectKeyFileForDeletion(ring + marker + PaddingPacket(ByteArray(4)).encoded + ring)

        assertTrue(inventory.complete, "marker and padding between rings must count as framing")
        assertEquals(2, inventory.primaries.size, "deletion must see both primaries across the framing")
    }

    @Test
    fun `a damaged secret packet retains the identity of its public portion`() {
        val ring = JcaPGPObjectFactory(developerRingBytes()).nextObject() as PGPPublicKeyRing
        val body = ring.publicKey.publicKeyPacket.encodedContents + byteArrayOf(254.toByte(), 9, 3)
        val encoded = ByteArrayOutputStream()
        BCPGOutputStream(encoded, PacketTags.SECRET_KEY, body.size.toLong()).use { it.write(body) }

        val inventory = inspectKeyFileForDeletion(encoded.toByteArray())

        assertFalse(inventory.complete, "a truncated S2K must make the inventory incomplete")
        val primary = inventory.primaries.singleOrNull()
        assertEquals(ring.publicKey.keyID, primary?.keyId, "the intact public portion must identify the key")
        assertTrue(primary?.secret == true, "the damaged packet must still be classified as secret")
    }

    @Test
    fun `a truncated secret packet still identifies its intact public portion`() {
        val ring = JcaPGPObjectFactory(developerRingBytes()).nextObject() as PGPPublicKeyRing
        val publicBody = ring.publicKey.publicKeyPacket.encodedContents
        val encoded = ByteArrayOutputStream()
        BCPGOutputStream(encoded, PacketTags.SECRET_KEY, publicBody.size.toLong() + 10).use { it.write(publicBody) }

        val inventory = inspectKeyFileForDeletion(encoded.toByteArray())

        assertFalse(inventory.complete, "a short body must prevent deletion")
        assertEquals(ring.publicKey.keyID, inventory.primaries.singleOrNull()?.keyId, "a short secret must retain its ID")
    }

    @Test
    fun `a headerless ring must account for all the input`() {
        val encoded = Base64.getEncoder().encodeToString(developerRingBytes())
        val inventory = inspectKeyFileForDeletion("$encoded\n-\ntrailing data".toByteArray())

        assertFalse(inventory.complete, "a dash must not hide extra content after a Base64 ring")
        assertEquals(1, inventory.primaries.size, "a damaged tail must not hide the decoded primary")
    }

    @Test
    fun `a Base64 ring in front of an armored block is found`() {
        val ring = developerRingBytes()
        val padding = PaddingPacket(ByteArray(3)).encoded
        // Whole Base64 groups, so no '=' ends the decoding before the armored block.
        val front = generateSequence(ring) { it + padding }.first { it.size % 3 == 0 }
        val file = Base64.getMimeEncoder().encodeToString(front) + "\n" + BundledDeveloperKey.ARMOR

        val inventory = inspectKeyFileForDeletion(file.toByteArray())

        assertEquals(2, inventory.primaries.size, "the ring without armor headers must not count as a note")
        assertFalse(inventory.complete, "a second ring in the file must prevent deletion")
    }

    @Test
    fun `a note in front of an armored block is allowed`() {
        val inventory = inspectKeyFileForDeletion("My key, 2026\n\n${BundledDeveloperKey.ARMOR}".toByteArray())

        assertTrue(inventory.complete, "a note is not key material")
        assertEquals(1, inventory.primaries.size, "only the armored key is in the file")
    }

    @Test
    fun `surplus bytes in a public subkey prevent deletion`() {
        val ring = JcaPGPObjectFactory(developerRingBytes()).nextObject() as PGPPublicKeyRing
        val subkey = ring.publicKeys.asSequence().first { !it.isMasterKey }.publicKeyPacket.encodedContents
        fun fileWith(body: ByteArray): ByteArray {
            val encoded = ByteArrayOutputStream()
            BCPGOutputStream(encoded, PacketTags.PUBLIC_SUBKEY, body.size.toLong()).use { it.write(body) }
            return ring.publicKey.publicKeyPacket.encoded + encoded.toByteArray()
        }

        assertTrue(inspectKeyFileForDeletion(fileWith(subkey)).complete, "the unmodified subkey must be accepted")
        val inventory = inspectKeyFileForDeletion(fileWith(subkey + developerRingBytes()))
        assertFalse(inventory.complete, "bytes the decoder ignores could be another ring")
    }

    @Test
    fun `a malformed marker prevents deletion`() {
        val inventory = inspectKeyFileForDeletion(developerRingBytes() + byteArrayOf(0xca.toByte(), 2, 0, 0))

        assertFalse(inventory.complete, "only a marker holding PGP is framing")
    }

    @Test
    fun `the bundled developer key is supported`() {
        assertEquals(
            PgpKeyRingSupport.Supported,
            inspectKeyRingSupport(BundledDeveloperKey.ARMOR.toByteArray()),
        )
    }

    @Test
    fun `a v4 primary with an unknown algorithm is reported by id`() {
        assertUnsupported(101)
    }

    @Test
    fun `a v6 key with an unknown algorithm is reported rather than accepted`() {
        // The case BouncyCastle accepts outright, as an opaque blob with a nonsense bit strength.
        val packets = keyPacket(tag = TAG_PUBLIC_KEY, version = 6, algorithm = PRIVATE_ALGORITHM)

        assertEquals(PgpKeyRingSupport.UnsupportedAlgorithm(PRIVATE_ALGORITHM), inspectKeyRingSupport(packets))
    }

    @Test
    fun `an unknown subkey is caught even though the ring parses without it`() {
        val ring = developerRingBytes()
        val withSubkey = ring + keyPacket(tag = TAG_PUBLIC_SUBKEY, version = 4, algorithm = PRIVATE_ALGORITHM)

        // Establish the premise first: BC reports this ring as fine, having dropped the subkey.
        val parsed = JcaPGPObjectFactory(ByteArrayInputStream(withSubkey)).nextObject()
        assertTrue(parsed is PGPPublicKeyRing, "expected BC to still parse a ring, got $parsed")
        assertTrue(
            parsed.publicKeys.asSequence().none { it.algorithm == PRIVATE_ALGORITHM },
            "premise broken: BC now surfaces the unknown subkey, so this guard can be simplified",
        )

        assertEquals(PgpKeyRingSupport.UnsupportedAlgorithm(PRIVATE_ALGORITHM), inspectKeyRingSupport(withSubkey))
    }

    @Test
    fun `a supported subkey after an unsupported one does not mask it`() {
        val packets = developerRingBytes() +
            keyPacket(tag = TAG_PUBLIC_SUBKEY, version = 4, algorithm = PRIVATE_ALGORITHM) +
            keyPacket(tag = TAG_PUBLIC_SUBKEY, version = 4, algorithm = RSA)

        assertEquals(PgpKeyRingSupport.UnsupportedAlgorithm(PRIVATE_ALGORITHM), inspectKeyRingSupport(packets))
    }

    @Test
    fun `the private experimental range is not treated as supported`() = assertUnsupported(PRIVATE_ALGORITHM)

    @Test
    fun `algorithms with composite key parsers still need explicit application support`() {
        for (id in listOf(30, 35)) assertUnsupported(id)
    }

    @Test
    fun `ML-KEM is never a primary or a standalone subkey`() {
        val unsupported = PgpKeyRingSupport.UnsupportedAlgorithm(35)
        for (tag in listOf(PacketTags.PUBLIC_KEY, PacketTags.SECRET_KEY)) {
            assertEquals(unsupported, inspectKeyRingSupport(developerRingBytes() + keyPacket(tag, 4, 35)))
        }
        for (tag in listOf(PacketTags.PUBLIC_SUBKEY, PacketTags.SECRET_SUBKEY)) {
            val orphan = keyPacket(tag, 4, 35)
            assertEquals(unsupported, inspectKeyRingSupport(orphan))
            assertFalse(inspectKeyFileForDeletion(orphan).complete)
        }
    }

    @Test
    fun `ML-KEM requires version four on both the subkey and its current primary`() {
        val unsupported = PgpKeyRingSupport.UnsupportedAlgorithm(35)
        for (tag in listOf(PacketTags.PUBLIC_SUBKEY, PacketTags.SECRET_SUBKEY)) {
            val primaryTag = if (tag == PacketTags.PUBLIC_SUBKEY) PacketTags.PUBLIC_KEY else PacketTags.SECRET_KEY
            val primary = keyPacket(primaryTag, 4, RSA)
            val subkey = keyPacket(tag, 4, 35)
            for (version in listOf(2, 3, 5, 6)) {
                val otherPrimary = keyPacket(primaryTag, version, RSA)
                assertEquals(unsupported, inspectKeyRingSupport(primary + otherPrimary + subkey))
                assertEquals(unsupported, inspectKeyRingSupport(primary + keyPacket(tag, version, 35)))
            }
        }
    }

    @Test
    fun `other composite algorithms remain unsupported as primaries and subkeys`() {
        for (id in listOf(30, 31, 36)) {
            assertUnsupported(id)
            for (tag in listOf(PacketTags.PUBLIC_SUBKEY, PacketTags.SECRET_SUBKEY)) {
                val packets = developerRingBytes() + keyPacket(tag, 4, id)
                assertEquals(PgpKeyRingSupport.UnsupportedAlgorithm(id), inspectKeyRingSupport(packets))
            }
        }
    }

    @Test
    fun `deletion checks damaged ML-KEM subkeys only in supported rings`() {
        val v4 = developerRingBytes()
        val v6 = BcPGPKeyPairGeneratorProvider().get(6, Date()).generateEd25519KeyPair().publicKey.encoded
        for (tag in listOf(PacketTags.PUBLIC_SUBKEY, PacketTags.SECRET_SUBKEY)) {
            val damaged = keyPacket(tag, 4, 35)
            assertFalse(inspectKeyFileForDeletion(v4 + damaged).complete)
            assertTrue(inspectKeyFileForDeletion(v4 + keyPacket(tag, 6, 35)).complete)
            assertTrue(inspectKeyFileForDeletion(v4 + v6 + damaged).complete)
        }
    }

    @Test
    fun `inspection refuses Diffie-Hellman algorithm 21`() = assertUnsupported(21)

    @Test
    fun `inspection refuses AEDH algorithm 23`() = assertUnsupported(23)

    @Test
    fun `inspection refuses AEDSA algorithm 24`() = assertUnsupported(24)

    private fun assertUnsupported(id: Int) {
        val packets = keyPacket(tag = TAG_PUBLIC_KEY, version = 4, algorithm = id)
        assertEquals(PgpKeyRingSupport.UnsupportedAlgorithm(id), inspectKeyRingSupport(packets))
    }

    @Test
    fun `garbage is not a key ring`() {
        assertEquals(PgpKeyRingSupport.NotAKeyRing, inspectKeyRingSupport(ByteArray(64) { it.toByte() }))
    }

    @Test
    fun `an empty input is not a key ring`() {
        assertEquals(PgpKeyRingSupport.NotAKeyRing, inspectKeyRingSupport(ByteArray(0)))
    }

    @Test
    fun `armor carrying no key packets is not a key ring`() {
        // A literal-data packet: structurally valid OpenPGP, just not keys.
        val literalData = byteArrayOf(0xCB.toByte(), 0x06, 0x62, 0x00, 0x00, 0x00, 0x00, 0x00)

        assertEquals(PgpKeyRingSupport.NotAKeyRing, inspectKeyRingSupport(literalData))
    }

    @Test
    fun `a truncated key packet is not a key ring`() {
        val full = keyPacket(tag = TAG_PUBLIC_KEY, version = 4, algorithm = RSA)

        assertEquals(PgpKeyRingSupport.NotAKeyRing, inspectKeyRingSupport(full.copyOf(full.size / 2)))
    }

    @Test
    fun `an indeterminate-length packet cannot hide an unknown algorithm in the tail`() {
        // 0xBB: old format, tag 14 (public subkey), length type 3 — "runs to end of input". A
        // walker that treated that as a clean stop would vouch for the supported ring in front of
        // it and never look at the v6 unknown key behind it.
        val hidden = developerRingBytes() +
            byteArrayOf(0xBB.toByte()) +
            keyPacket(tag = TAG_PUBLIC_SUBKEY, version = 6, algorithm = PRIVATE_ALGORITHM)

        assertEquals(PgpKeyRingSupport.NotAKeyRing, inspectKeyRingSupport(hidden))
    }

    @Test
    fun `a partial-length packet cannot hide an unknown algorithm in the tail`() {
        // 0xCE: new format, tag 14. 0xE1 is in the 224..254 partial-length range, which continues
        // in chunks this walker deliberately does not follow.
        val hidden = developerRingBytes() +
            byteArrayOf(0xCE.toByte(), 0xE1.toByte()) +
            keyPacket(tag = TAG_PUBLIC_SUBKEY, version = 4, algorithm = PRIVATE_ALGORITHM)

        assertEquals(PgpKeyRingSupport.NotAKeyRing, inspectKeyRingSupport(hidden))
    }

    @Test
    fun `a blob far too large to be a key ring is refused without decoding all of it`() {
        // The guard runs on a file the user picked, before anything is copied. Nine megabytes of
        // plausible-looking packets must not become nine megabytes of heap on a phone.
        val oversized = ByteArray(9 * 1024 * 1024) { 0xB0.toByte() }

        assertEquals(PgpKeyRingSupport.NotAKeyRing, inspectKeyRingSupport(oversized))
    }

    // ---- fixtures -------------------------------------------------------------------------

    /** The bundled key as binary packets, so crafted packets can be appended to a real ring. */
    private fun developerRingBytes(): ByteArray =
        PGPUtil.getDecoderStream(ByteArrayInputStream(BundledDeveloperKey.ARMOR.toByteArray()))
            .use { it.readBytes() }
            .also {
                // Sanity: it must really be a ring, or the appended-subkey tests prove nothing.
                val ring = JcaPGPObjectFactory(ByteArrayInputStream(it)).nextObject()
                require(ring is PGPPublicKeyRing) { "fixture is not a public ring: $ring" }
            }

    /**
     * One old-format key packet with the given version and algorithm, padded with enough dummy
     * key material to look plausible. Only the header and the first few body bytes are ever read.
     */
    private fun keyPacket(tag: Int, version: Int, algorithm: Int): ByteArray {
        val body = mutableListOf<Byte>()
        body += version.toByte()
        repeat(4) { body += 0x00 } // creation time
        if (version <= 3) repeat(2) { body += 0x00 } // validity period
        body += algorithm.toByte()
        if (version >= 5) repeat(4) { body += 0x00 } // key material length
        repeat(32) { body += 0x2A } // stand-in key material

        val header = (0x80 or (tag shl 2)).toByte() // old format, one-byte length
        return byteArrayOf(header, body.size.toByte()) + body.toByteArray()
    }

    private companion object {
        const val PRIVATE_ALGORITHM = 100
        const val RSA = 1
        const val TAG_PUBLIC_KEY = 6
        const val TAG_PUBLIC_SUBKEY = 14
    }
}
