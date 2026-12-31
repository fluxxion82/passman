package ai.passman.pgp.service

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.pgp.EncryptionKeyUnavailableException
import ai.passman.pgp.singleKeyRef
import ai.passman.pgp.utils.PgpEncryptionKeys
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpKeys
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.Date
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPairGeneratorProvider

class PgpMlKemSelectionTest {
    private val dir = Files.createTempDirectory("pgp-mlkem").toFile()
    private val fixtures = PgpMessageFixtures(dir)
    private val created = System.currentTimeMillis() - 86_400_000L

    @AfterTest
    fun cleanup() {
        dir.deleteRecursively()
    }

    @Test
    fun `RFC 9980 recipient gets one ML-KEM packet that its secret key opens`() {
        fun fixture(kind: String): File {
            val bytes = assertNotNull(javaClass.getResourceAsStream("/rfc9980/v4-$kind.asc")).use { it.readBytes() }
            return File(dir, "$kind.asc").apply { writeBytes(bytes) }
        }
        val public = fixture("public")
        val secret = fixture("secret")
        val subkey = PgpKeys.loadPublicKeyRing(public.path).publicKeys.asSequence().single { !it.isMasterKey }
        assertEquals(35, subkey.algorithm)
        val message = encryptAndCheck(public.path, subkey, PgpEncryptionKeys())
        val result = fixtures.client.decryptPgpMessage(message, secret.path.singleKeyRef(), "")
        assertEquals("message", assertIs<Outcome.Success<PgpDecryption>>(result).value.output)
    }

    @Test
    fun `newest ML-KEM subkey wins with full fingerprint breaking ties in either packet order`() {
        val ring = fixtures.historicalSigner(rsa = true) {}
        val older = bind(ring, mlKem(created - 60_000))
        val first = bind(ring, mlKem())
        val second = bind(ring, mlKem(), flags = KeyFlags.ENCRYPT_STORAGE)
        val sorted = listOf(first, second).sortedBy { it.fingerprint.toHexString() }
        assertRecipient(ring, sorted[0], older, sorted[1], sorted[0])
        assertRecipient(ring, sorted[0], sorted[0], sorted[1], older)
    }

    @Test
    fun `newer public copies supply candidates while revocations apply across all copies`() {
        val ring = fixtures.historicalSigner(rsa = true) {}
        val older = bind(ring, mlKem(created - 60_000))
        val newer = bind(ring, mlKem())
        val latest = PGPPublicKeyRing.insertPublicKey(ring.certificate, newer)
        val revoked = PGPPublicKey.addCertification(newer, fixtures.revocation(ring, newer))
        val withdrawal = PGPPublicKeyRing.insertPublicKey(ring.certificate, revoked)
        assertRecipient(ring, newer, older, account = PgpEncryptionKeys(publicRings = listOf(latest)))
        assertRecipient(
            ring, older, older,
            account = PgpEncryptionKeys(publicRings = listOf(latest, withdrawal)),
        )
    }

    @Test
    fun `invalid revoked expired and non-encrypting bindings fall back to the original classical recipient`() {
        val ring = fixtures.historicalSigner(rsa = true) {}
        val classical = PgpKeys.readPublicKey(ring.publicPath)
        val bare = mlKem()
        val bound = bind(ring, bare)
        val revoked = PGPPublicKey.addCertification(bound, fixtures.revocation(ring, bound))
        assertRecipient(ring, bound, bound)
        assertRecipient(ring, classical, revoked)
        assertRecipient(ring, classical, bare)
        assertRecipient(ring, classical, bind(ring, bare, signer = fixtures.other))
        assertRecipient(ring, classical, bind(ring, bare, lifetime = 60))
        assertRecipient(ring, classical, bind(ring, bare, flags = KeyFlags.SIGN_DATA))
        assertRecipient(ring, classical, bind(ring, bound, flags = null, at = created + 1000))
    }

    @Test
    fun `classical subkeys keep their packet order when ML-KEM is unavailable`() {
        val ring = fixtures.ring("Recipient", extraEncryptionSubkey = true)
        val keys = ring.certificate.publicKeys.asSequence().filter { it.isEncryptionKey }.toList()
        assertEquals(2, keys.size)
        val bare = mlKem()
        assertRecipient(ring, keys.first(), bare)
        val reversed = PGPPublicKeyRing(listOf(ring.certificate.publicKey, keys[1], keys[0], bare))
        File(ring.publicPath).writeBytes(reversed.encoded)
        encryptAndCheck(ring.publicPath, keys[1], PgpEncryptionKeys())
    }

    @Test
    fun `weak ML-KEM bindings neither grant nor supersede encryption permission`() {
        val ring = fixtures.historicalSigner(rsa = true) {}
        val classical = PgpKeys.readPublicKey(ring.publicPath)
        val bare = mlKem()
        val strong = bind(ring, bare)
        for (hash in listOf(HashAlgorithmTags.MD5, HashAlgorithmTags.SHA1, HashAlgorithmTags.RIPEMD160)) {
            assertRecipient(ring, classical, bind(ring, bare, hash = hash))
            val later = bind(ring, strong, hash = hash, flags = null, at = created + 1000)
            assertRecipient(ring, strong, later)
        }
    }

    @Test
    fun `ML-KEM must carry encryption flags even on a flagless ring and cannot disable legacy signing`() {
        val ring = fixtures.historicalSigner(rsa = true)
        val primary = ring.certificate.publicKey
        val bare = mlKem()
        assertRecipient(ring, primary, bind(ring, bare, flags = null))
        val flagged = bind(ring, bare)
        assertRecipient(ring, flagged, flagged)
        val copies = PgpKeys.readCertificates(File(ring.publicPath))
        val signing = PgpKeys.readSecretKey(ring.secretPath.singleKeyRef(), copies)
        assertEquals(primary.keyID, signing.keyID)
        assertRecipient(ring, primary, PGPPublicKey.addCertification(flagged, fixtures.revocation(ring, flagged)))
    }

    @Test
    fun `certify-only RSA retains its fallback when ML-KEM cannot encrypt`() {
        val ring = fixtures.historicalSigner(rsa = true, primaryFlags = KeyFlags.CERTIFY_OTHER)
        val primary = ring.certificate.publicKey
        val bound = bind(ring, mlKem())
        assertRecipient(ring, bound, bound)
        assertRecipient(ring, primary, PGPPublicKey.addCertification(bound, fixtures.revocation(ring, bound)))
    }

    @Test
    fun `encryptFile rejects a signing key before writing any bytes`() {
        val plain = File(dir, "plain.txt").apply { writeText("message") }
        val output = ByteArrayOutputStream()
        assertFailsWith<EncryptionKeyUnavailableException> {
            PgpHelper.encryptFile(output, plain, fixtures.recipient.certificate.publicKey, true, true)
        }
        assertEquals(0, output.size())
    }

    private fun mlKem(time: Long = created): PGPPublicKey =
        BcPGPKeyPairGeneratorProvider().get(4, Date(time)).generateMLKEM768X25519KeyPair()
            .asSubkey(BcKeyFingerprintCalculator()).publicKey

    private fun bind(
        ring: PgpMessageFixtures.Ring,
        subkey: PGPPublicKey,
        flags: Int? = KeyFlags.ENCRYPT_COMMS,
        hash: Int = HashAlgorithmTags.SHA512,
        at: Long = created,
        lifetime: Long = 0,
        signer: PgpMessageFixtures.Ring = ring,
    ): PGPPublicKey {
        val primary = ring.certificate.publicKey
        val key = signer.signingKey
        val builder = BcPGPContentSignerBuilder(key.publicKey.algorithm, hash)
        val signature = PGPSignatureGenerator(builder, key.publicKey).apply {
            init(PGPSignature.SUBKEY_BINDING, PgpKeys.getPrivateKey(key, signer.password))
            setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setSignatureCreationTime(false, Date(at))
                if (flags != null) setKeyFlags(false, flags)
                if (lifetime > 0) setKeyExpirationTime(false, lifetime)
            }.generate())
        }.generateCertification(primary, subkey)
        // Bouncy Castle itself refuses these hashes for ML-KEM subkeys (RFC 9980, section 7.2).
        val weak = hash in listOf(HashAlgorithmTags.MD5, HashAlgorithmTags.SHA1, HashAlgorithmTags.RIPEMD160)
        if (signer === ring) assertEquals(!weak, fixtures.verifiesBinding(signature, primary, subkey), "hash $hash")
        return PGPPublicKey.addCertification(subkey, signature)
    }

    private fun assertRecipient(
        ring: PgpMessageFixtures.Ring,
        expected: PGPPublicKey,
        vararg added: PGPPublicKey,
        account: PgpEncryptionKeys = PgpEncryptionKeys(),
    ) {
        var certificate = ring.certificate
        for (subkey in added) certificate = PGPPublicKeyRing.insertPublicKey(certificate, subkey)
        File(ring.publicPath).writeBytes(certificate.encoded)
        encryptAndCheck(ring.publicPath, expected, account)
    }

    private fun encryptAndCheck(path: String, expected: PGPPublicKey, account: PgpEncryptionKeys): String {
        val encrypted = fixtures.client.encryptPgpMessage("message", path.singleKeyRef(), account)
        val message = assertIs<Outcome.Success<String>>(encrypted).value
        PGPUtil.getDecoderStream(message.byteInputStream()).use { input ->
            val recipients = PGPEncryptedDataList(input)
            assertEquals(1, recipients.size())
            val packet = assertIs<PGPPublicKeyEncryptedData>(recipients[0])
            assertEquals(expected.algorithm, packet.algorithm)
            assertEquals(expected.keyID, packet.keyIdentifier.keyId)
        }
        return message
    }
}
