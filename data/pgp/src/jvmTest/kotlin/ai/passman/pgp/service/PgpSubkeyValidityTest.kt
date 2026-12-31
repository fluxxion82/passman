package ai.passman.pgp.service

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.pgp.EncryptionKeyUnavailableException
import ai.passman.pgp.SigningKeyUnavailableException
import ai.passman.pgp.singleKeyRef
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpEncryptionKeys
import ai.passman.pgp.utils.PgpKeys
import java.io.File
import java.nio.file.Files
import java.util.Date
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator

class PgpSubkeyValidityTest {
    private val dir = Files.createTempDirectory("pgp-subkeys").toFile()
    private val fixtures = PgpMessageFixtures(dir)

    @AfterTest
    fun cleanup() {
        dir.deleteRecursively()
    }

    @Test
    fun `revocation on a repeated subkey prevents encryption`() {
        val ring = fixtures.recipient
        val recipient = ring.publicPath.singleKeyRef()
        val key = PgpKeys.readPublicKey(recipient)
        val revocation = fixtures.revocation(ring, key)
        File(recipient.path).writeBytes(ring.certificate.encoded + key.publicKeyPacket.encoded + revocation.encoded)

        checkOccurrences(PgpKeys.loadPublicKeyRing(recipient.path), key)
        assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(recipient) }
    }

    @Test
    fun `a valid binding on only the second occurrence permits encryption`() {
        val ring = fixtures.recipient
        val recipient = ring.publicPath.singleKeyRef()
        val key = PgpKeys.readPublicKey(recipient)
        val primary = ring.certificate.publicKey
        File(recipient.path).writeBytes(primary.encoded + key.publicKeyPacket.encoded + key.encoded)

        assertTrue(PgpKeys.readPublicKey(recipient).hasFingerprint(key.fingerprint))
    }

    @Test
    fun `revocation on a repeated secret subkey prevents signing`() {
        val ring = fixtures.rsaRing("Signer")
        val signer = ring.secretPath.singleKeyRef()
        val secret = PgpKeys.readSecretKey(signer)
        val key = secret.publicKey
        val unbound = PGPPublicKey.removeCertification(key, key.signatures.asSequence().single())
        val revoked = PGPPublicKey.addCertification(unbound, fixtures.revocation(ring, key))
        val duplicate = PGPSecretKey.replacePublicKey(secret, revoked)
        File(signer.path).writeBytes(PgpKeys.loadSecretKeyRing(signer).encoded + duplicate.encoded)

        checkOccurrences(PgpKeys.loadSecretKeyRing(signer).toCertificate(), key)
        assertFailsWith<SigningKeyUnavailableException> { PgpKeys.readSecretKey(signer) }
    }

    private fun checkOccurrences(certificate: PGPPublicKeyRing, key: PGPPublicKey) {
        val copies = certificate.publicKeys.asSequence().filter { it.hasFingerprint(key.fingerprint) }.toList()
        assertEquals(2, copies.size)
        val binding = copies.first().signatures.asSequence().single()
        val revocation = copies.last().signatures.asSequence().single()
        assertEquals(PGPSignature.SUBKEY_BINDING, binding.signatureType)
        assertEquals(PGPSignature.SUBKEY_REVOCATION, revocation.signatureType)
        assertTrue(fixtures.verifiesBinding(binding, certificate.publicKey, copies.first()))
        assertTrue(fixtures.verifiesBinding(revocation, certificate.publicKey, copies.last()))
    }

    @Test
    fun `a future binding cannot authorize new encryption`() {
        val ring = fixtures.historicalSigner(rsa = true) {
            setSignatureCreationTime(false, Date(System.currentTimeMillis() + 86_400_000))
        }
        val key = ring.certificate.publicKeys.asSequence().single { !it.isMasterKey }
        val binding = key.signatures.asSequence().single()
        assertTrue(fixtures.verifiesBinding(binding, ring.certificate.publicKey, key))
        assertTrue(binding.creationTime.after(Date()))
        assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(ring.publicPath.singleKeyRef()) }
    }

    @Test
    fun `a future self-certification cannot authorize new signing`() {
        val ring = fixtures.historicalSigner(certifiedAt = Date(System.currentTimeMillis() + 86_400_000))
        val primary = ring.certificate.publicKey
        assertTrue(primary.creationTime.before(Date()))
        assertTrue(primary.signatures.asSequence().single().creationTime.after(Date()))
        assertFailsWith<SigningKeyUnavailableException> { PgpKeys.readSecretKey(ring.secretPath.singleKeyRef()) }
    }

    @Test
    fun `an expired binding signature cannot grant encryption`() {
        val ring = fixtures.historicalSigner(rsa = true) { setSignatureExpirationTime(false, 86_400) }
        val key = ring.certificate.publicKeys.asSequence().single { !it.isMasterKey }
        val binding = key.signatures.asSequence().single()
        assertTrue(fixtures.verifiesBinding(binding, ring.certificate.publicKey, key))
        assertEquals(0L, binding.hashedSubPackets.keyExpirationTime)
        assertEquals(86_400L, binding.hashedSubPackets.signatureExpirationTime)
        assertTrue(binding.creationTime.time + 86_400_000 < System.currentTimeMillis())
        assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(ring.publicPath.singleKeyRef()) }
    }

    @Test
    fun `a newer binding without flags supersedes earlier encryption permission`() {
        val ring = fixtures.historicalSigner(rsa = true) {}
        val primary = ring.certificate.publicKey
        val key = PgpKeys.readPublicKey(ring.publicPath)
        val later = PGPSignatureGenerator(fixtures.signerBuilder(primary), primary).apply {
            init(PGPSignature.SUBKEY_BINDING, PgpKeys.getPrivateKey(ring.signingKey, ring.password))
            setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setSignatureCreationTime(false, Date(key.creationTime.time + 86_400_000))
            }.generate())
        }.generateCertification(primary, key)
        assertTrue(fixtures.verifiesBinding(later, primary, key))
        val updated = PGPPublicKey.addCertification(key, later)
        File(ring.publicPath).writeBytes(PGPPublicKeyRing.insertPublicKey(ring.certificate, updated).encoded)

        // RFC 9580 §5.2.3.10 supersedes the entire older binding. The primary still carries
        // flags, so this is not a legacy flagless ring and the new binding grants no usage.
        assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(ring.publicPath.singleKeyRef()) }
    }

    @Test
    fun `recertifying the same user id without expiration removes its earlier expiry`() {
        val ring = fixtures.historicalSigner(lifetimeSeconds = 86_400, rsa = true)
        val primary = ring.certificate.publicKey
        val id = primary.userIDs.next()
        val renewal = PGPSignatureGenerator(fixtures.signerBuilder(primary), primary).apply {
            init(PGPSignature.POSITIVE_CERTIFICATION, PgpKeys.getPrivateKey(ring.signingKey, ring.password))
        }.generateCertification(id, primary)
        val updated = PGPPublicKey.addCertification(primary, id, renewal)
        File(ring.publicPath).writeBytes(updated.encoded)
        assertTrue(PgpKeys.readPublicKey(ring.publicPath).hasFingerprint(primary.fingerprint))
    }

    @Test
    fun `an expired recipient subkey still decrypts historical messages`() {
        val ring = fixtures.historicalSigner(rsa = true) { setKeyExpirationTime(false, 86_400) }
        val key = ring.certificate.publicKeys.asSequence().single { !it.isMasterKey }
        assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(ring.publicPath.singleKeyRef()) }
        val encrypted = PgpHelper.signAndEncrypt(
            "old".encodeToByteArray(), fixtures.sender.signingKey, fixtures.sender.password, key, true,
        )
        val result = fixtures.client.decryptPgpMessage(encrypted.decodeToString(), ring.secretPath.singleKeyRef(), ring.password)
        assertEquals("old", assertIs<Outcome.Success<PgpDecryption>>(result).value.output)
    }

    @Test
    fun `a revoked public-only subkey in a secret copy rules out encryption to the clean certificate`() {
        val ring = fixtures.recipient
        val recipient = ring.publicPath.singleKeyRef()
        val key = PgpKeys.readPublicKey(recipient)
        val copy = fixtures.secretCopyWithPublicOnly(ring, key)
        val account = PgpEncryptionKeys(
            publicRings = PgpKeys.readCertificates(File(ring.publicPath)),
            secretCertificates = PgpKeys.readCertificates(File(copy)),
        )
        assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(recipient, account) }
    }

    @Test
    fun `a revoked public-only subkey in a secret copy rules out signing with the selected ring`() {
        val ring = fixtures.rsaRing("Signer")
        val signer = ring.secretPath.singleKeyRef()
        assertEquals(ring.signingId, PgpKeys.readSecretKey(signer).keyID)
        val copy = fixtures.secretCopyWithPublicOnly(ring, ring.candidate.key)
        val account = PgpKeys.readCertificates(File(ring.publicPath)) + PgpKeys.readCertificates(File(copy))
        assertFailsWith<SigningKeyUnavailableException> { PgpKeys.readSecretKey(signer, account) }
    }

    @Test
    fun `a primary without a verified self-certification cannot sign or be encrypted to`() {
        val ring = fixtures.historicalSigner(rsa = true)
        // The flagless legacy ring is usable before its certification is broken.
        assertTrue(PgpKeys.readPublicKey(ring.publicPath.singleKeyRef()).isMasterKey)
        assertTrue(PgpKeys.readSecretKey(ring.secretPath.singleKeyRef()).isMasterKey)
        val broken = fixtures.withoutValidSelfCertification(ring)
        assertEquals(0, with(PgpHelper) { broken.certificate.publicKey.selfCertifications().count() })
        assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(broken.publicPath.singleKeyRef()) }
        assertFailsWith<SigningKeyUnavailableException> { PgpKeys.readSecretKey(broken.secretPath.singleKeyRef()) }
    }

    @Test
    fun `a revoked user id in a refreshed public copy cannot grant signing through an older secret ring`() {
        val original = fixtures.historicalSigner(primaryFlags = KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA)
        val signer = original.secretPath.singleKeyRef()
        assertEquals(original.signingId, PgpKeys.readSecretKey(signer).keyID)

        // The second ID has no flags of its own. Only the revoked ID ever granted signing.
        val refreshed = fixtures.withSecondUserId(original, revokeFirst = true)
        val account = PgpKeys.readCertificates(File(refreshed.publicPath))
        assertFailsWith<SigningKeyUnavailableException> { PgpKeys.readSecretKey(signer, account) }
    }

    @Test
    fun `a revoked user id's old expiry does not end a certificate renewed on another id`() {
        val ring = fixtures.renewedAfterRevokedUserId()
        assertTrue(PgpKeys.readPublicKey(ring.publicPath.singleKeyRef()).isMasterKey)
        assertTrue(PgpKeys.readSecretKey(ring.secretPath.singleKeyRef()).isMasterKey)
        val encrypted = fixtures.client.encryptPgpMessage("renewed", ring.publicPath.singleKeyRef())
        val decrypted = fixtures.client.decryptPgpMessage(
            assertIs<Outcome.Success<String>>(encrypted).value, ring.secretPath.singleKeyRef(), ring.password,
        )
        assertEquals("renewed", assertIs<Outcome.Success<PgpDecryption>>(decrypted).value.output)
    }

    @Test
    fun `equally recent conflicting primary flags cannot add up to the certify-only RSA exception`() {
        val sign = KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA
        val ring = fixtures.historicalSigner(rsa = true, primaryFlags = sign)
        val primary = ring.certificate.publicKey
        val original = primary.signatures.asSequence().single()
        val id = "Second <second@example.com>"
        val second = PGPSignatureGenerator(fixtures.signerBuilder(primary), primary).apply {
            init(PGPSignature.POSITIVE_CERTIFICATION, PgpKeys.getPrivateKey(ring.signingKey, ring.password))
            setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setSignatureCreationTime(false, original.creationTime)
                setKeyFlags(true, KeyFlags.CERTIFY_OTHER or KeyFlags.AUTHENTICATION)
            }.generate())
        }.generateCertification(id, primary)
        val certificate = PGPPublicKeyRing(listOf(PGPPublicKey.addCertification(primary, id, second)))
        File(ring.publicPath).writeBytes(certificate.encoded)
        val certified = with(PgpHelper) { certificate.publicKey.selfCertifications().map { it.signature }.toList() }
        assertEquals(2, certified.size)
        assertEquals(1, certified.map { it.creationTime }.distinct().size)
        assertEquals(1, certificate.publicKeys.asSequence().count())

        // Neither set permits encryption. Only their intersection is certify-only.
        assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(ring.publicPath.singleKeyRef()) }
    }

    @Test
    fun `a flagless legacy RSA ring still encrypts and decrypts`() {
        val ring = fixtures.historicalSigner(rsa = true)
        val encrypted = fixtures.client.encryptPgpMessage("legacy", ring.publicPath.singleKeyRef())
        val decrypted = fixtures.client.decryptPgpMessage(
            assertIs<Outcome.Success<String>>(encrypted).value, ring.secretPath.singleKeyRef(), ring.password,
        )
        assertEquals("legacy", assertIs<Outcome.Success<PgpDecryption>>(decrypted).value.output)
    }
}
