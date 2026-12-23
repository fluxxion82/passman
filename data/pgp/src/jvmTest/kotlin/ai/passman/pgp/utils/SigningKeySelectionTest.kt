package ai.passman.pgp.utils

import ai.passman.pgp.singleKeyRef
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.keys.model.RSA
import ai.passman.pgp.service.PgpMessageFixtures
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.bcpg.SecretKeyPacket
import org.bouncycastle.bcpg.SignatureSubpacketTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider

class SigningKeySelectionTest {
    private lateinit var directory: File
    private lateinit var fixtures: PgpMessageFixtures

    @BeforeTest
    fun setUp() {
        directory = Files.createTempDirectory("pgp-signing-key-selection").toFile()
        fixtures = PgpMessageFixtures(directory)
    }

    @AfterTest
    fun tearDown() {
        directory.deleteRecursively()
    }

    @Test
    fun `generated RSA ring selects its verified signing subkey`() {
        val ring = fixtures.rsaRing("Sender")

        assertEquals(ring.signingId, PgpKeys.readSecretKey(ring.secretPath).keyID)
    }

    @Test
    fun `generated EdDSA ring selects its primary`() {
        val ring = fixtures.sender

        assertEquals(ring.certificate.publicKey.keyID, PgpKeys.readSecretKey(ring.secretPath).keyID)
    }

    @Test
    fun `a ring without flags selects the first algorithm capable key`() {
        val ring = fixtures.historicalSigner()
        val secretRing = PgpKeys.loadSecretKeyRing(ring.secretPath)
        assertTrue(secretRing.publicKeys.asSequence().flatMap { it.signatures.asSequence() }.none { signature ->
            signature.hashedSubPackets?.hasSubpacket(SignatureSubpacketTags.KEY_FLAGS) == true ||
                signature.unhashedSubPackets?.hasSubpacket(SignatureSubpacketTags.KEY_FLAGS) == true
        })
        val firstCapable = secretRing.secretKeys.asSequence().first { it.isSigningKey }

        assertEquals(firstCapable.keyID, PgpKeys.readSecretKey(ring.secretPath).keyID)
    }

    @Test
    fun `a signing only RSA primary cannot be selected to encrypt`() {
        val ring = fixtures.rsaRingWithUsage(PASSWORD, KeyFlags.SIGN_DATA, ENCRYPTION_FLAGS).generatePublicKeyRing()
        val file = File(directory, "only-sign.pgp").apply { writeBytes(PGPPublicKeyRing(listOf(ring.publicKey)).encoded) }
        assertIs<Outcome.Error>(fixtures.client.encryptPgpMessage("message", file.path.singleKeyRef()))
    }

    @Test
    fun `newer verified usage flags on another public copy take precedence`() {
        val signer = fixtures.historicalSigner(rsa = true)
        val primary = signer.certificate.publicKey
        val update = PGPSignatureGenerator(fixtures.signerBuilder(primary), primary).apply {
            init(PGPSignature.DIRECT_KEY, PgpKeys.getPrivateKey(signer.signingKey, signer.password))
            setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setSignatureCreationTime(false, java.util.Date(primary.creationTime.time + 1000))
                setKeyFlags(true, KeyFlags.SIGN_DATA)
            }.generate())
        }.generateCertification(primary)
        val signingCopy = PGPPublicKeyRing(listOf(PGPPublicKey.addCertification(primary, update)))
        assertIs<Outcome.Success<String>>(
            fixtures.client.clearSign("text", signer.secretPath.singleKeyRef(), signer.password, listOf(signingCopy)),
        )
        val later = PGPSignatureGenerator(fixtures.signerBuilder(primary), primary).apply {
            init(PGPSignature.DIRECT_KEY, PgpKeys.getPrivateKey(signer.signingKey, signer.password))
            setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setSignatureCreationTime(false, java.util.Date(update.creationTime.time + 1000))
                setKeyFlags(true, KeyFlags.CERTIFY_OTHER)
            }.generate())
        }.generateCertification(primary)
        val certifyCopy = PGPPublicKeyRing(listOf(PGPPublicKey.addCertification(primary, later)))
        assertIs<Outcome.Error>(
            fixtures.client.clearSign("text", signer.secretPath.singleKeyRef(), signer.password, listOf(signingCopy, certifyCopy)),
        )
    }

    @Test
    fun `a certify only primary and encryption only subkey are refused by every signing operation`() {
        val generator = fixtures.rsaRingWithUsage(PASSWORD, KeyFlags.CERTIFY_OTHER, ENCRYPTION_FLAGS)
        val secretPath = saveSecretRing(generator.generateSecretKeyRing())
        val publicPath = File(directory, "recipient.asc").absolutePath
        PgpKeys.savePublicKeyRingToFile(generator.generatePublicKeyRing(), publicPath)

        assertSigningOperationsRefuse(secretPath, publicPath, PASSWORD)
    }

    @Test
    fun `the committed certify only RSA ring is refused for signing`() {
        val secretPath = "src/jvmTest/resources/pgpTestPrivateKey.asc"
        val publicPath = "src/jvmTest/resources/pgpTestPublicKey.asc"

        assertSigningOperationsRefuse(secretPath, publicPath, "password")
    }

    @Test
    fun `a signing flag on an invalid subkey binding grants no signing permission`() {
        val ring = fixtures.rsaRingWithUsage(PASSWORD, KeyFlags.CERTIFY_OTHER, ENCRYPTION_FLAGS)
            .generateSecretKeyRing()
        val primary = ring.secretKey.publicKey
        val subkey = ring.secretKeys.asSequence().single { !it.isMasterKey }
        val other = thirdPartyKey
        val invalidBinding = PGPSignatureGenerator(fixtures.signerBuilder(other.publicKey), other.publicKey).apply {
            init(PGPSignature.SUBKEY_BINDING, other.privateKey)
            setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setKeyFlags(true, KeyFlags.SIGN_DATA)
                setIssuerFingerprint(false, primary)
            }.generate())
            setUnhashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setIssuerKeyID(false, primary.keyID)
            }.generate())
        }.generateCertification(primary, subkey.publicKey)
        val updated = PGPPublicKey.addCertification(subkey.publicKey, invalidBinding)
        val secretPath = saveSecretRing(
            PGPSecretKeyRing.insertSecretKey(ring, PGPSecretKey.replacePublicKey(subkey, updated)),
        )

        val reloaded = PgpKeys.loadSecretKeyRing(secretPath)
        val reloadedPrimary = reloaded.secretKey.publicKey
        val reloadedSubkey = reloaded.getSecretKey(subkey.keyID).publicKey
        val signBinding = reloadedSubkey.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().single {
            val flags = it.hashedSubPackets?.keyFlags ?: 0
            flags and KeyFlags.SIGN_DATA != 0
        }
        assertEquals(KeyFlags.CERTIFY_OTHER, primaryCertification(reloadedPrimary).hashedSubPackets.keyFlags)
        assertEquals(reloadedPrimary.keyID, signBinding.keyID)
        assertFalse(fixtures.verifiesBinding(signBinding, reloadedPrimary, reloadedSubkey))

        assertCannotSign(secretPath)
    }

    @Test
    fun `an invalid binding carrying the only hashed flags prevents legacy fallback`() {
        val ring = fixtures.rsaRingWithUsage(PASSWORD, primaryFlags = null, subkeyFlags = ENCRYPTION_FLAGS)
            .generateSecretKeyRing()
        val primary = ring.secretKey.publicKey
        val subkey = ring.secretKeys.asSequence().single { !it.isMasterKey }
        val binding = subkey.publicKey.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().single()
        val unbound = PGPPublicKey.removeCertification(subkey.publicKey, binding)
        // The subkey claims the primary issued this binding but signs it with its own private key.
        val forged = PGPSignatureGenerator(fixtures.signerBuilder(subkey.publicKey), subkey.publicKey).apply {
            init(PGPSignature.SUBKEY_BINDING, PgpKeys.getPrivateKey(subkey, PASSWORD))
            setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setKeyFlags(true, KeyFlags.SIGN_DATA)
                setIssuerFingerprint(false, primary)
            }.generate())
            setUnhashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setIssuerKeyID(false, primary.keyID)
            }.generate())
        }.generateCertification(primary, subkey.publicKey)
        val updated = PGPPublicKey.addCertification(unbound, forged)
        val secretPath = saveSecretRing(
            PGPSecretKeyRing.insertSecretKey(ring, PGPSecretKey.replacePublicKey(subkey, updated)),
        )

        val reloaded = PgpKeys.loadSecretKeyRing(secretPath)
        val reloadedPrimary = reloaded.secretKey.publicKey
        val reloadedSubkey = reloaded.getSecretKey(subkey.keyID).publicKey
        assertFalse(primaryCertification(reloadedPrimary).hashedSubPackets.hasSubpacket(SignatureSubpacketTags.KEY_FLAGS))
        val flagged = reloaded.publicKeys.asSequence().flatMap { it.signatures.asSequence() }.single {
            it.hashedSubPackets?.hasSubpacket(SignatureSubpacketTags.KEY_FLAGS) == true
        }
        assertEquals(reloadedSubkey.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().single(), flagged)
        assertEquals(KeyFlags.SIGN_DATA, flagged.hashedSubPackets.keyFlags)
        assertEquals(reloadedPrimary.keyID, flagged.keyID)
        assertFalse(fixtures.verifiesBinding(flagged, reloadedPrimary, reloadedSubkey))

        assertCannotSign(secretPath)
    }

    @Test
    fun `a third party certification carrying the only hashed flags prevents legacy fallback`() {
        val ring = PgpKeys.loadSecretKeyRing(fixtures.historicalSigner().secretPath)
        val primary = ring.secretKey.publicKey
        val userId = primary.userIDs.asSequence().single()
        val other = thirdPartyKey
        val certification = PGPSignatureGenerator(fixtures.signerBuilder(other.publicKey), other.publicKey).apply {
            init(PGPSignature.POSITIVE_CERTIFICATION, other.privateKey)
            setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setKeyFlags(true, KeyFlags.SIGN_DATA)
                setIssuerFingerprint(false, other.publicKey)
            }.generate())
            setUnhashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setIssuerKeyID(false, other.keyID)
            }.generate())
        }.generateCertification(userId, primary)
        val updated = PGPPublicKey.addCertification(primary, userId, certification)
        val secretPath = saveSecretRing(
            PGPSecretKeyRing.insertSecretKey(ring, PGPSecretKey.replacePublicKey(ring.secretKey, updated)),
        )

        val reloaded = PgpKeys.loadSecretKeyRing(secretPath).publicKeys.asSequence().single()
        val certifications = reloaded.getSignaturesForID(userId).asSequence().toList()
        assertEquals(2, certifications.size)
        val self = certifications.single { it.keyID == reloaded.keyID }
        val thirdParty = certifications.single { it.keyID == other.keyID }
        val verifier = JcaPGPContentVerifierBuilderProvider().setProvider(PgpHelper.BOUNCY_PROVIDER)
        self.init(verifier, reloaded)
        assertTrue(self.verifyCertification(userId, reloaded))
        assertFalse(self.hashedSubPackets.hasSubpacket(SignatureSubpacketTags.KEY_FLAGS))
        thirdParty.init(verifier, other.publicKey)
        assertTrue(thirdParty.verifyCertification(userId, reloaded))
        assertEquals(KeyFlags.SIGN_DATA, thirdParty.hashedSubPackets.keyFlags)

        assertCannotSign(secretPath)
    }

    @Test
    fun `an unhashed signing flag grants no signing permission`() {
        val ring = fixtures.rsaRingWithUsage(
            PASSWORD, primaryFlags = null, subkeyFlags = ENCRYPTION_FLAGS,
            unhashedPrimaryFlags = KeyFlags.SIGN_DATA,
        ).generateSecretKeyRing()
        val secretPath = saveSecretRing(ring)

        // The hashed encryption flags on the subkey keep the ring out of the flagless fallback.
        val primary = PgpKeys.loadSecretKeyRing(secretPath).secretKey.publicKey
        val certification = primaryCertification(primary)
        assertFalse(certification.hashedSubPackets.hasSubpacket(SignatureSubpacketTags.KEY_FLAGS))
        assertEquals(KeyFlags.SIGN_DATA, certification.unhashedSubPackets.keyFlags)

        assertCannotSign(secretPath)
    }

    @Test
    fun `a sign flagged GNU dummy primary is skipped for the usable signing subkey`() {
        val ring = fixtures.rsaRingWithUsage(
            PASSWORD, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA, KeyFlags.SIGN_DATA,
        ).generateSecretKeyRing()
        val primary = ring.secretKey.publicKey
        val dummy = PGPSecretKey(
            SecretKeyPacket(
                primary.publicKeyPacket,
                SymmetricKeyAlgorithmTags.NULL,
                SecretKeyPacket.USAGE_SHA1,
                S2K.gnuDummyS2K(S2K.GNUDummyParams.noPrivateKey()),
                null,
                null,
            ),
            primary,
        )
        val secretPath = saveSecretRing(PGPSecretKeyRing.insertSecretKey(ring, dummy))

        val reloaded = PgpKeys.loadSecretKeyRing(secretPath)
        assertTrue(reloaded.secretKey.isSigningKey)
        assertTrue(reloaded.secretKey.isPrivateKeyEmpty)
        assertEquals(S2K.GNU_DUMMY_S2K, reloaded.secretKey.s2K.type)
        val certification = primaryCertification(reloaded.secretKey.publicKey)
        assertEquals(KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA, certification.hashedSubPackets.keyFlags)
        val subkey = reloaded.secretKeys.asSequence().single { !it.isMasterKey }
        assertFalse(subkey.isPrivateKeyEmpty)

        assertEquals(subkey.keyID, PgpKeys.readSecretKey(secretPath).keyID)
    }

    private fun primaryCertification(primary: PGPPublicKey): PGPSignature {
        val userId = primary.userIDs.asSequence().single()
        val certification = primary.getSignaturesForID(userId).asSequence().single()
        certification.init(
            JcaPGPContentVerifierBuilderProvider().setProvider(PgpHelper.BOUNCY_PROVIDER), primary,
        )
        assertTrue(certification.verifyCertification(userId, primary))
        return certification
    }

    private fun saveSecretRing(ring: PGPSecretKeyRing): String =
        File(directory, "sender-secret.asc").absolutePath.also { PgpKeys.saveSecretKeyRingToFile(ring, it) }

    private fun assertCannotSign(secretPath: String) {
        val failure = assertFailsWith<PGPException> { PgpKeys.readSecretKey(secretPath) }
        assertEquals(CANNOT_SIGN, failure.message)
    }

    private fun assertSigningOperationsRefuse(secretPath: String, publicPath: String, password: String) {
        val text = "Test message"
        val input = File(directory, "message.txt").apply { writeText(text) }.absolutePath
        val signedFile = File(directory, "signed.asc").absolutePath
        val encryptedFile = File(directory, "encrypted.asc").absolutePath
        val client = fixtures.client
        val outcomes = mapOf(
            "clearSign" to client.clearSign(text, secretPath.singleKeyRef(), password),
            "clearSignFile" to client.clearSignFile(input, signedFile, secretPath.singleKeyRef(), password),
            "sign" to client.sign(text, secretPath.singleKeyRef(), password, armor = true, digestName = "SHA256"),
            "signAndEncrypt" to client.signAndEncrypt(text, publicPath.singleKeyRef(), secretPath.singleKeyRef(), password),
            "signAndEncryptFile" to client.signAndEncryptFile(input, encryptedFile, publicPath.singleKeyRef(), secretPath.singleKeyRef(), password),
        )

        assertCannotSign(secretPath)
        for ((operation, outcome) in outcomes) {
            val error = assertIs<Outcome.Error>(outcome, operation)
            assertEquals(CANNOT_SIGN, error.message, operation)
            assertEquals(PgpFailure.SignFailure, error.cause, operation)
        }
    }

    private companion object {
        val thirdPartyKey by lazy { PgpKeys.createKeyPair(3072, RSA) }
        const val PASSWORD = "sender-password"
        const val CANNOT_SIGN = "This key cannot sign."
        const val ENCRYPTION_FLAGS = KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE
    }
}
