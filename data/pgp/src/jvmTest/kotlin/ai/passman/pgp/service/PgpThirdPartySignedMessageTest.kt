package ai.passman.pgp.service

import ai.passman.pgp.singleKeyRef
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.pgp.service.PgpMessageFixtures.Layout
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpKeys
import java.io.File
import java.nio.file.Files
import java.util.Date
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider
import org.junit.After
import org.junit.Test

class PgpThirdPartySignedMessageTest {
    private val directory = Files.createTempDirectory("pgp-third-party").toFile()
    private val fixtures = PgpMessageFixtures(directory)
    private val client = fixtures.client
    private val recipient get() = fixtures.recipient
    private val sender get() = fixtures.sender
    private val other get() = fixtures.other
    private val text = "first line\nsecond line"
    private val input = File(directory, "message.asc")
    private val output = File(directory, "decrypted.txt")

    @After
    fun tearDown() {
        directory.deleteRecursively()
    }

    private fun decrypt(message: String, ring: PgpMessageFixtures.Ring = recipient) =
        client.decryptPgpMessage(message, ring.secretPath.singleKeyRef(), ring.password)

    private fun verify(message: String, paths: List<String> = listOf(sender.publicPath)) =
        client.verifyAndDecrypt(message, recipient.secretPath.singleKeyRef(), recipient.password, paths)

    private fun verifyFile(paths: List<String>) =
        client.verifyAndDecryptFile(input.absolutePath, output, recipient.secretPath.singleKeyRef(), recipient.password, paths)

    private fun assertDecryption(outcome: Outcome<PgpDecryption>, expected: String, signature: PgpSignatureStatus) {
        val result = assertIs<Outcome.Success<PgpDecryption>>(outcome).value
        assertEquals(expected, result.output)
        assertEquals(signature, result.signature)
    }

    @Test
    fun `plain decrypt reports the claimed sender without verifying`() {
        assertDecryption(decrypt(fixtures.signed(text)), text, PgpSignatureStatus.Unchecked(listOf(sender.signingId)))
    }

    @Test
    fun `plain decrypt reads BZIP2 signed data`() {
        val message = fixtures.message(text, layout = Layout.BZIP2)
        assertDecryption(decrypt(message), text, PgpSignatureStatus.Unchecked(listOf(sender.signingId)))
    }

    @Test
    fun `plain decrypt reads a leading signature`() {
        val message = fixtures.message(text, layout = Layout.LEADING_SIGNATURE)
        assertDecryption(decrypt(message), text, PgpSignatureStatus.Unchecked(listOf(sender.signingId)))
    }

    @Test
    fun `plain decrypt counts each claimed signer once`() {
        val message = fixtures.message(text, signers = listOf(sender, other))
        val result = assertIs<Outcome.Success<PgpDecryption>>(decrypt(message)).value
        assertEquals(text, result.output)
        val ids = assertIs<PgpSignatureStatus.Unchecked>(result.signature).claimedSignerKeyIds
        assertEquals(listOf(sender.signingId, other.signingId).sorted(), ids.sorted())
    }

    @Test
    fun `both recipients decrypt in either entry order`() {
        val rings = listOf(recipient, other)
        val results = listOf(rings, rings.reversed()).flatMap { order ->
            val message = fixtures.message(text, recipients = order, signers = emptyList())
            rings.map { decrypt(message, it) }
        }
        results.forEach { assertDecryption(it, text, PgpSignatureStatus.Unsigned) }
    }

    @Test
    fun `plain decrypt distinguishes a nonrecipient`() {
        val error = assertIs<Outcome.Error>(decrypt(fixtures.unsigned(text), other))
        assertEquals(PgpFailure.NotEncryptedToKey, error.cause)
        assertEquals("This message was not encrypted to the selected key.", error.message)
    }

    @Test
    fun `plain decrypt refuses unprotected messages and files`() {
        val message = fixtures.message(text, signers = emptyList(), integrity = false)
        input.writeText(message)
        val result = decrypt(message)
        val file = client.decryptPgpFile(input.absolutePath, output.absolutePath, recipient.secretPath.singleKeyRef(), recipient.password)

        assertFalse(output.exists())
        val expected = Outcome.Error("This message has no integrity protection and was refused.", PgpFailure.DecryptFailure)
        assertEquals(expected, result)
        assertEquals(expected, file)
    }

    @Test
    fun `verify refuses unprotected messages and files`() {
        val message = fixtures.message(text, integrity = false)
        input.writeText(message)
        val result = verify(message)
        val file = verifyFile(listOf(sender.publicPath))

        assertFalse(output.exists())
        val expected = Outcome.Error("This message has no integrity protection and was refused.", PgpFailure.DecryptAndVerifyFailure)
        assertEquals(expected, result)
        assertEquals(expected, file)
    }

    @Test
    fun `verify finds the sender after unrelated and corrupt files`() {
        val corrupt = File(directory, "corrupt.asc").apply { writeText("not a key") }
        val paths = listOf(other.publicPath, corrupt.absolutePath, sender.publicPath)
        assertDecryption(verify(fixtures.signed(text), paths), text, sender.verified)
    }

    @Test
    fun `verify uses the public certificate of a locked secret ring`() {
        val result = verify(fixtures.signed(text), listOf(sender.secretPath))
        assertDecryption(result, text, sender.verified)
    }

    @Test
    fun `missing sender reports the claimed id and leaves no file`() {
        val message = fixtures.signed(text)
        input.writeText(message)
        val paths = listOf(recipient.publicPath)
        val results = listOf(verify(message, paths), verifyFile(paths))

        assertFalse(output.exists())
        for (result in results) {
            val error = assertIs<Outcome.Error>(result)
            assertEquals(sender.signingId, assertIs<PgpFailure.SignerKeyNotFound>(error.cause).keyId)
            assertContains(error.message, "%016X".format(sender.signingId))
        }
    }

    @Test
    fun `verify distinguishes a signature over different content`() {
        val message = fixtures.message(text, signedText = "different content")
        val error = assertIs<Outcome.Error>(verify(message))
        assertEquals(PgpFailure.SignatureMismatch, error.cause)
        assertEquals("The signature does not match this message.", error.message)
    }

    @Test
    fun `verify distinguishes an unsigned message`() {
        val error = assertIs<Outcome.Error>(verify(fixtures.unsigned(text)))
        assertEquals(PgpFailure.MessageNotSigned, error.cause)
        assertEquals("This message is not signed. Use Decrypt instead.", error.message)
    }

    @Test
    fun `verify refuses two signatures`() {
        val message = fixtures.message(text, signers = listOf(sender, other))
        val error = assertIs<Outcome.Error>(verify(message, listOf(sender.publicPath, other.publicPath)))
        assertEquals(PgpFailure.DecryptAndVerifyFailure, error.cause)
        assertEquals("This message carries more than one signature, which this version cannot verify.", error.message)
    }

    @Test
    fun `bound signing subkey identifies its primary`() {
        val ring = fixtures.ring("Signer", signingSubkey = true)
        val message = fixtures.message(text, signers = listOf(ring))
        assertDecryption(verify(message, listOf(ring.publicPath)), text, ring.verified)
    }

    @Test
    fun `stripping the binding disqualifies the signing subkey`() {
        val ring = fixtures.ring("Signer", signingSubkey = true)
        val message = fixtures.message(text, signers = listOf(ring))
        assertInvalid(verify(message, listOf(fixtures.withoutBinding(ring))), invalidBinding)
    }

    private val invalidBinding = "The signing key is not validly bound to an imported key."
    private val revoked = "The key that signed this message has been revoked."
    private val expiredKey = "The key that signed this message had expired when it was signed."

    private fun assertInvalid(result: Outcome<PgpDecryption>, message: String) {
        val error = assertIs<Outcome.Error>(result)
        assertEquals(PgpFailure.SignerKeyInvalid, error.cause)
        assertEquals(message, error.message)
    }

    @Test
    fun `a binding without a back signature disqualifies the signing subkey`() {
        val ring = fixtures.ring("Signer", signingSubkey = true, backSignature = false)
        val primary = ring.certificate.publicKey
        val key = ring.candidate.key
        val binding = key.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().single()
        binding.init(JcaPGPContentVerifierBuilderProvider().setProvider(PgpHelper.BOUNCY_PROVIDER), primary)
        check(binding.verifyCertification(primary, key))
        check(binding.hashedSubPackets.embeddedSignatures.isEmpty)
        check(binding.unhashedSubPackets.embeddedSignatures.isEmpty)

        val message = fixtures.message(text, signers = listOf(ring))
        assertInvalid(verify(message, listOf(ring.publicPath)), invalidBinding)
    }

    @Test
    fun `verify rejects a revoked primary`() {
        val message = fixtures.message(text)
        assertInvalid(verify(message, listOf(fixtures.withRevocation(sender))), revoked)
    }

    @Test
    fun `verify rejects a revoked signing subkey`() {
        val ring = fixtures.ring("Signer", signingSubkey = true)
        val message = fixtures.message(text, signers = listOf(ring))
        assertInvalid(verify(message, listOf(fixtures.withRevocation(ring))), revoked)
    }

    @Test
    fun `a primary revocation in a second copy invalidates the first copy`() {
        val ring = fixtures.ring("Signer", signingSubkey = true)
        val message = fixtures.message(text, signers = listOf(ring))
        val second = fixtures.withRevocation(ring, target = ring.certificate.publicKey)
        assertInvalid(verify(message, listOf(ring.publicPath, second)), revoked)
    }

    @Test
    fun `verify ignores a revocation that does not verify under the primary`() {
        val path = fixtures.withRevocation(sender, revoker = other)
        assertDecryption(verify(fixtures.message(text), listOf(path)), text, sender.verified)
    }

    @Test
    fun `verify rejects a signature made after primary expiry`() {
        val ring = fixtures.historicalSigner(lifetimeSeconds = 86_400)
        val message = fixtures.message(text, signers = listOf(ring))
        assertInvalid(verify(message, listOf(ring.publicPath)), expiredKey)
    }

    @Test
    fun `verify rejects a signature made after signing subkey expiry`() {
        val ring = fixtures.ring("Signer", signingSubkey = true, subkeyLifetimeSeconds = 60)
        val afterExpiry = Date(ring.candidate.key.creationTime.time + 120_000)
        val message = fixtures.message(text, signers = listOf(ring), created = afterExpiry)
        assertInvalid(verify(message, listOf(ring.publicPath)), expiredKey)
    }

    @Test
    fun `verify accepts a primary with an expiry in the future`() {
        val ring = fixtures.historicalSigner(lifetimeSeconds = 30 * 86_400L)
        val message = fixtures.message(text, signers = listOf(ring))
        assertDecryption(verify(message, listOf(ring.publicPath)), text, ring.verified)
    }

    @Test
    fun `verify rejects a signature created before the signing key`() {
        val beforeCreation = Date(sender.candidate.key.creationTime.time - 60_000)
        val error = assertIs<Outcome.Error>(verify(fixtures.message(text, created = beforeCreation)))
        assertEquals(PgpFailure.SignerKeyInvalid, error.cause)
    }

    @Test
    fun `verify rejects an expired document signature`() {
        val ring = fixtures.historicalSigner()
        val yesterday = Date(System.currentTimeMillis() - 86_400_000L)
        val message = fixtures.message(text, signers = listOf(ring), created = yesterday, lifetimeSeconds = 60)
        assertInvalid(verify(message, listOf(ring.publicPath)), "This signature has expired.")
    }

    @Test
    fun `plain decrypt refuses an AEAD packet with a NULL session algorithm`() {
        assertIs<Outcome.Error>(decrypt(fixtures.message(text, layout = Layout.NULL_SESSION_AEAD)))
    }

    @Test
    fun `verify refuses an AEAD packet with a NULL session algorithm`() {
        assertIs<Outcome.Error>(verify(fixtures.message(text, layout = Layout.NULL_SESSION_AEAD)))
    }

    @Test
    fun `wrong passphrase preserves an existing verification destination`() {
        input.writeText(fixtures.message(text))
        output.writeText("existing contents")
        val result = client.verifyAndDecryptFile(
            input.absolutePath, output, recipient.secretPath.singleKeyRef(), "wrong", listOf(sender.publicPath),
        )

        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(result).cause)
        assertEquals(true, output.exists())
        assertEquals("existing contents", output.readText())
    }

    @Test
    fun `lookup tries distinct signing keys under the same primary`() {
        val ring = fixtures.ring("Signer", signingSubkey = true)
        val message = fixtures.message(text, signers = listOf(ring))
        val secret = PgpKeys.loadSecretKeyRing(recipient.secretPath)
        val result = PgpHelper.decryptAndVerify(message.encodeToByteArray(), secret, recipient.password) { id ->
            assertEquals(ring.signingId, id)
            // Simulate an id collision within the certificate without generating colliding keys.
            listOf(PgpHelper.SignerCandidate(ring.certificate, ring.certificate.publicKey), ring.candidate)
        }
        assertEquals(text, result.bytes.decodeToString())
        assertEquals(ring.verified, result.signature)
    }

    @Test
    fun `hashed issuer fingerprint excludes a key that verifies the signature`() {
        val message = fixtures.signedWithMismatchedIssuerFingerprint(text)
        val error = assertIs<Outcome.Error>(verify(message))
        assertEquals(sender.signingId, assertIs<PgpFailure.SignerKeyNotFound>(error.cause).keyId)
    }

    @Test
    fun `canonical text verifies without changing literal line endings`() {
        val literal = "first  \nsecond\t\nthird"
        val message = fixtures.message(
            literal,
            signatureType = PGPSignature.CANONICAL_TEXT_DOCUMENT,
            signedText = literal.replace("\n", "\r\n"),
        )
        assertDecryption(verify(message), literal, sender.verified)
    }

    @Test
    fun `lookup tries a second candidate when the first does not verify`() {
        val message = fixtures.signed(text)
        val secret = PgpKeys.loadSecretKeyRing(recipient.secretPath)
        val result = PgpHelper.decryptAndVerify(message.encodeToByteArray(), secret, recipient.password) { id ->
            assertEquals(sender.signingId, id)
            // Inject both hits for the same lookup without needing a real key-id collision.
            listOf(other.candidate, sender.candidate)
        }

        assertEquals(text, result.bytes.decodeToString())
        assertEquals(sender.verified, result.signature)
    }

    @Test
    fun `verify resumes after a compressed literal`() {
        val message = fixtures.message(text, layout = Layout.COMPRESSED_LITERAL)
        assertDecryption(verify(message), text, sender.verified)
    }

    @Test
    fun `plain decrypt reports unsigned data`() {
        assertDecryption(decrypt(fixtures.unsigned(text)), text, PgpSignatureStatus.Unsigned)
    }

    @Test
    fun `both paths report a wrong passphrase`() {
        val plain = client.decryptPgpMessage(fixtures.unsigned(text), recipient.secretPath.singleKeyRef(), "wrong")
        val verified = client.verifyAndDecrypt(fixtures.signed(text), recipient.secretPath.singleKeyRef(), "wrong", listOf(sender.publicPath))

        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(plain).cause)
        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(verified).cause)
    }

    @Test
    fun `both paths reject a tampered message`() {
        assertIs<Outcome.Error>(decrypt(fixtures.tampered(fixtures.unsigned(text))))
        assertIs<Outcome.Error>(verify(fixtures.tampered(fixtures.signed(text))))
    }
}
