package ai.passman.pgp.service

import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.keys.model.RSA
import ai.passman.pgp.EncryptionKeyUnavailableException
import ai.passman.pgp.SelectedKeyUnavailableException
import ai.passman.pgp.SigningKeyUnavailableException
import ai.passman.pgp.singleKeyRef
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpEncryptionKeys
import ai.passman.pgp.utils.PgpKeys
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.BCPGOutputStream
import org.bouncycastle.bcpg.PacketTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.bcpg.RSAPublicBCPGKey
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPSecretKeyRing
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.math.BigInteger
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class PgpSelectedCertificateTest {
    private val dir = Files.createTempDirectory("pgp-selected").toFile()
    private val fixtures = PgpMessageFixtures(dir)
    private val client = fixtures.client

    @AfterTest
    fun cleanup() {
        dir.deleteRecursively()
    }

    @Test
    fun `selected primary controls the recipient across file orders`() {
        val a = fixtures.recipient
        val b = fixtures.sender
        val file = File(dir, "both.pgp")
        for (order in listOf(listOf(a, b), listOf(b, a))) {
            file.writeBytes(order.first().certificate.encoded + order.last().certificate.encoded)
            for (chosen in order) {
                val ciphertext = assertIs<Outcome.Success<String>>(
                    client.encryptPgpMessage("exact", PgpKeyRef(file.path, chosen.verified.primaryFingerprint)),
                ).value
                val result = client.decryptPgpMessage(ciphertext, chosen.secretPath.singleKeyRef(), chosen.password)
                assertEquals("exact", assertIs<Outcome.Success<PgpDecryption>>(result).value.output)
            }
        }
    }

    @Test
    fun `public and secret copies of one certificate encrypt and decrypt together`() {
        val ring = fixtures.recipient
        val file = File(dir, "combined.pgp")
        file.writeBytes(ring.certificate.encoded + PgpKeys.loadSecretKeyRing(ring.secretPath).encoded)
        val selected = PgpKeyRef(file.path, ring.verified.primaryFingerprint)
        val encrypted = assertIs<Outcome.Success<String>>(client.encryptPgpMessage("exact", selected)).value
        val decrypted = client.decryptPgpMessage(encrypted, selected, ring.password)
        assertEquals("exact", assertIs<Outcome.Success<PgpDecryption>>(decrypted).value.output)
    }

    @Test
    fun `a revocation in either the public or secret copy rules out encryption`() {
        val ring = fixtures.recipient
        val secret = PgpKeys.loadSecretKeyRing(ring.secretPath)
        val revoked = PgpKeys.loadPublicKeyRing(fixtures.withRevocation(ring))
        val revokedSecret = PGPSecretKeyRing.replacePublicKeys(secret, revoked)
        assertTrue(revokedSecret.publicKey.hasRevocation())
        assertFalse(secret.publicKey.hasRevocation())
        val file = File(dir, "combined.pgp")
        val recipient = PgpKeyRef(file.path, ring.verified.primaryFingerprint)
        for (bytes in listOf(revoked.encoded + secret.encoded, ring.certificate.encoded + revokedSecret.encoded)) {
            file.writeBytes(bytes)
            // Ambiguous selection would refuse even the clean pair, masking a lost revocation.
            assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(recipient) }
        }
    }

    @Test
    fun `different primary fingerprints sharing a key id remain ambiguous with or without a selection`() {
        // V3 takes the id from the modulus alone. Vary the public exponent to obtain two
        // distinct public packets for lookup without searching for a fingerprint collision.
        val key = rsaKey
        val other = RSAPublicBCPGKey(key.modulus, BigInteger.valueOf(17))
        val file = File(dir, "ambiguous.pgp")
        file.writeBytes(v3Packet(key) + v3Packet(other))
        val primaries = PgpKeys.readCertificates(file).map { it.publicKey }
        assertEquals(2, primaries.size)
        assertEquals(primaries.first().keyID, primaries.last().keyID)
        assertFalse(primaries.first().hasFingerprint(primaries.last().fingerprint))
        assertFailsWith<SelectedKeyUnavailableException> { PgpKeys.readPublicKey(file.path) }
        // The path-only overload refuses any two primaries. Only an explicit selection
        // reaches the key-id collision check.
        for (primary in primaries) {
            // Alone in a file, each packet is an encryptable legacy key.
            val alone = File(dir, "alone.pgp").apply { writeBytes(primary.encoded) }
            assertTrue(PgpKeys.readPublicKey(alone.path.singleKeyRef()).hasFingerprint(primary.fingerprint))
            val selected = PgpKeyRef(file.path, primary.fingerprint.joinToString("") { "%02X".format(it) })
            assertFailsWith<SelectedKeyUnavailableException> { PgpKeys.readPublicKey(selected) }
        }
    }

    @Test
    fun `signing reads only the first armored block, as the listing does`() {
        val primary = fixtures.datedKey()
        val subkey = fixtures.datedKey(created = primary.publicKey.creationTime)
        val later = PgpKeys.loadSecretKeyRing(fixtures.historicalSigner(key = primary, signingSubkey = subkey).secretPath)
        val file = File(dir, "blocks.asc")
        val readPast = BLOCK_SIZES.filter { size ->
            val first = sizedRing(size) { id ->
                PgpKeys.loadSecretKeyRing(
                    fixtures.historicalSigner(key = primary, primaryFlags = KeyFlags.CERTIFY_OTHER, userId = id).secretPath,
                ).encoded
            }
            file.writeBytes(armored(first) + armored(later.encoded))
            val listed = PgpKeys.readCertificates(file).single()
            assertEquals(1, listed.publicKeys.asSequence().count(), "listing of a $size-byte first block")
            val selected = PgpKeyRef(file.path, listed.publicKey.fingerprint.joinToString("") { "%02X".format(it) })
            runCatching { PgpKeys.readSecretKey(selected) }.exceptionOrNull() !is SigningKeyUnavailableException
        }
        assertEquals(emptyList(), readPast, "first-block sizes at which selection used the second block")
    }

    @Test
    fun `encryption reads only the first armored block, as the listing does`() {
        val primary = fixtures.datedKey(rsa = true)
        val later = fixtures.historicalSigner(rsa = true, key = primary, encryptionBinding = {}).certificate
        val file = File(dir, "blocks.asc")
        val readPast = BLOCK_SIZES.filter { size ->
            val first = sizedRing(size) { id ->
                val flags = KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA
                fixtures.historicalSigner(rsa = true, key = primary, primaryFlags = flags, userId = id).certificate.encoded
            }
            file.writeBytes(armored(first) + armored(later.encoded))
            val listed = PgpKeys.readCertificates(file).single()
            assertEquals(1, listed.publicKeys.asSequence().count(), "listing of a $size-byte first block")
            val selected = PgpKeyRef(file.path, listed.publicKey.fingerprint.joinToString("") { "%02X".format(it) })
            runCatching { PgpKeys.readPublicKey(selected) }.exceptionOrNull() !is EncryptionKeyUnavailableException
        }
        assertEquals(emptyList(), readPast, "first-block sizes at which selection used the second block")
    }

    /** A ring whose encoding is exactly [size] bytes, or the natural size for 0, padded through its user ID. */
    private fun sizedRing(size: Int, ring: (String) -> ByteArray): ByteArray {
        val base = "Blocks <blocks@example.com>"
        var id = base
        // Signature MPIs can lose leading zero bytes. Certification is deterministic here,
        // so vary the padding on each retry even if the size correction repeats a length.
        repeat(64) { attempt ->
            val bytes = ring(id)
            if (size == 0 || bytes.size == size) return bytes
            val padding = (id.length - base.length + size - bytes.size).coerceAtLeast(0)
            id = base + attempt.toString().padEnd(padding, 'x')
        }
        error("no user ID gives a $size-byte ring")
    }

    private fun armored(bytes: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { it.write(bytes) }
        return out.toByteArray()
    }

    @Test
    fun `an elapsed v3 packet validity period rules out encryption`() {
        val key = rsaKey
        val file = File(dir, "v3.pgp")
        file.writeBytes(v3Packet(key, validDays = 1))
        val primary = PgpKeys.loadPublicKeyRing(file.path).publicKey
        assertEquals(3, primary.version)
        assertEquals(86_400L, primary.validSeconds)
        assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(file.path.singleKeyRef()) }
    }

    private companion object {
        val rsaKey by lazy { PgpKeys.createKeyPair(3072, RSA).publicKey.publicKeyPacket.key as RSAPublicBCPGKey }

        // Around Kotlin's 8 KiB copy buffer, so one first block ends exactly at a buffer boundary.
        val BLOCK_SIZES = listOf(0, 8190, 8191, 8192, 8193, 8194)
    }

    private fun v3Packet(key: RSAPublicBCPGKey, validDays: Int = 0): ByteArray {
        // PublicKeyPacket has no public constructor accepting the two validity octets.
        val body = ByteArrayOutputStream()
        DataOutputStream(body).use {
            it.writeByte(PublicKeyPacket.VERSION_3)
            it.writeInt((System.currentTimeMillis() / 1000 - 7 * 86_400).toInt())
            it.writeShort(validDays)
            it.writeByte(PublicKeyAlgorithmTags.RSA_GENERAL)
            it.write(key.encoded)
        }
        val packet = ByteArrayOutputStream()
        BCPGOutputStream(packet, PacketTags.PUBLIC_KEY, body.size().toLong()).use { body.writeTo(it) }
        return packet.toByteArray()
    }

    @Test
    fun `selected signer and decryption key can both be second in a file`() {
        val a = fixtures.recipient
        val b = fixtures.sender
        val file = File(dir, "both-secret.pgp")
        file.writeBytes(PgpKeys.loadSecretKeyRing(a.secretPath).encoded + PgpKeys.loadSecretKeyRing(b.secretPath).encoded)
        for ((recipient, signer) in listOf(a to b, b to a)) {
            val ciphertext = assertIs<Outcome.Success<String>>(
                client.signAndEncrypt(
                    "exact", recipient.publicPath.singleKeyRef(),
                    PgpKeyRef(file.path, signer.verified.primaryFingerprint), signer.password,
                ),
            ).value
            val selected = PgpKeyRef(file.path, recipient.verified.primaryFingerprint)
            val verified = client.verifyAndDecrypt(ciphertext, selected, recipient.password, listOf(file.path))
            assertIs<Outcome.Error>(client.decryptPgpMessage(ciphertext, signer.secretPath.singleKeyRef(), signer.password))
            assertEquals(signer.verified, assertIs<Outcome.Success<PgpDecryption>>(verified).value.signature)
        }
    }

    @Test
    fun `expired signer refused for new messages`() {
        val expired = fixtures.historicalSigner(lifetimeSeconds = 86_400)
        assertIs<Outcome.Error>(
            client.signAndEncrypt("exact", fixtures.recipient.publicPath.singleKeyRef(), expired.secretPath.singleKeyRef(), expired.password),
        )
    }

    @Test
    fun `a stale selection preserves the destination and identical public copies are usable`() {
        val recipient = fixtures.recipient
        val chosen = recipient.publicPath.singleKeyRef()
        val source = File(dir, "message").apply { writeText("exact") }
        val destination = File(dir, "result").apply { writeText("keep") }
        val cert = recipient.certificate.encoded
        File(chosen.path).writeBytes(fixtures.other.certificate.encoded)
        assertIs<Outcome.Error>(client.encryptPgpFile(source.path, destination.path, chosen))
        assertEquals("keep", destination.readText())

        File(chosen.path).writeBytes(cert + cert)
        assertIs<Outcome.Success<String>>(client.encryptPgpFile(source.path, destination.path, chosen))
        val decrypted = client.decryptPgpMessage(destination.readText(), recipient.secretPath.singleKeyRef(), recipient.password)
        assertEquals("exact", assertIs<Outcome.Success<PgpDecryption>>(decrypted).value.output)
    }

    @Test
    fun `a revoked recipient is refused for new encryption`() {
        val revoked = fixtures.withRevocation(fixtures.recipient)
        assertIs<Outcome.Error>(client.encryptPgpMessage("exact", revoked.singleKeyRef()))
    }

    @Test
    fun `a signing subkey requires the binding accepted by verification`() {
        val ring = fixtures.rsaRingWithUsage(
            "pwd", KeyFlags.CERTIFY_OTHER, KeyFlags.SIGN_DATA, backSignature = false,
        ).generateSecretKeyRing()
        val secret = File(dir, "no-back-signature").apply { writeBytes(ring.encoded) }
        assertIs<Outcome.Error>(client.clearSign("exact", secret.path.singleKeyRef(), "pwd"))
    }

    @Test
    fun `expired primary cannot create messages but can still decrypt old content`() {
        val ring = fixtures.historicalSigner(lifetimeSeconds = 86_400, rsa = true)
        val recipient = ring.publicPath.singleKeyRef()
        val secret = ring.secretPath.singleKeyRef()
        val bytes = PgpHelper.signAndEncrypt(
            "old".encodeToByteArray(), fixtures.sender.signingKey, fixtures.sender.password, ring.certificate.publicKey, true,
        )
        val result = client.decryptPgpMessage(bytes.decodeToString(), secret, ring.password)
        assertEquals("old", assertIs<Outcome.Success<PgpDecryption>>(result).value.output)
        assertIs<Outcome.Error>(client.encryptPgpMessage("new", recipient))
        assertIs<Outcome.Error>(client.clearSign("new", secret, ring.password))
        assertIs<Outcome.Error>(client.sign("new", secret, ring.password, true, "SHA256"))
    }

    @Test
    fun `a revoked copy rules out a signing subkey even with its original secret ring`() {
        val sender = fixtures.rsaRing("Sender")
        val revoked = fixtures.withRevocation(sender)
        val copies = PgpKeys.readCertificates(File(revoked))
        val signer = sender.secretPath.singleKeyRef()
        assertIs<Outcome.Error>(client.clearSign("text", signer, sender.password, copies))
        assertIs<Outcome.Error>(
            client.signAndEncrypt(
                "text", fixtures.recipient.publicPath.singleKeyRef(), signer, sender.password,
                PgpEncryptionKeys(publicRings = copies),
            ),
        )
    }
}
