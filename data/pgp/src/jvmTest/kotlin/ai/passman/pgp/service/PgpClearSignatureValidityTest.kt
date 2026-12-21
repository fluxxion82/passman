package ai.passman.pgp.service

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.domain.pgp.model.PgpVerifiedText
import ai.passman.pgp.singleKeyRef
import ai.passman.pgp.utils.PgpKeys
import java.io.File
import java.nio.file.Files
import java.util.Date
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.openpgp.PGPPublicKeyRing

/**
 * Clear-sign verification checks the certificate the user chose, under the same candidate and
 * validity rules as decrypt-and-verify, and reports the same verified status.
 */
class PgpClearSignatureValidityTest {
    private val dir = Files.createTempDirectory("pgp-clear-sign").toFile()
    private val fixtures = PgpMessageFixtures(dir)
    private val client = fixtures.client
    private val sender get() = fixtures.sender
    private val other get() = fixtures.other
    private val text = "first line\nsecond line"

    @AfterTest
    fun cleanup() {
        dir.deleteRecursively()
    }

    private fun PgpMessageFixtures.Ring.at(path: String) = PgpKeyRef(path, verified.primaryFingerprint)

    private fun verify(message: String, signer: PgpKeyRef, account: List<PGPPublicKeyRing> = emptyList()) =
        client.verifyClearSignature(message, signer, account)

    private fun verify(message: String, path: String) = verify(message, path.singleKeyRef())

    /** The encrypted counterpart: the same signer, through decrypt-and-verify. */
    private fun verifyEncrypted(signers: List<PgpMessageFixtures.Ring>, path: String, created: Date? = null): Outcome<PgpDecryption> {
        val message = fixtures.message(text, signers = signers, created = created)
        return client.verifyAndDecrypt(message, fixtures.recipient.secretPath.singleKeyRef(), fixtures.recipient.password, listOf(path))
    }

    private fun bothCertificates(): File = File(dir, "both.pgp").apply {
        writeBytes(sender.certificate.encoded + other.certificate.encoded)
    }

    private fun assertVerified(expected: PgpSignatureStatus.Verified, outcome: Outcome<PgpVerifiedText>): PgpVerifiedText {
        val verified = assertIs<Outcome.Success<PgpVerifiedText>>(outcome, (outcome as? Outcome.Error)?.message).value
        assertEquals(expected, verified.signature)
        return verified
    }

    private fun assertInvalid(message: String, outcome: Outcome<*>) {
        val error = assertIs<Outcome.Error>(outcome, "verification succeeded")
        assertEquals(PgpFailure.SignerKeyInvalid, error.cause)
        assertEquals(message, error.message)
    }

    @Test
    fun `a clear signature by the chosen primary returns the signed text and names its signer`() {
        val verified = assertVerified(sender.verified, verify(fixtures.clearSigned(text), sender.publicPath))
        assertEquals(text, verified.text)
    }

    @Test
    fun `trailing spaces and tabs added after signing verify but are absent from the signed text`() {
        val original = "  first line\n\n\tsecond line"
        val signed = fixtures.clearSigned(original)
        val padded = signed.replace(original, "  first line \t\n \t\n\tsecond line\t ")
        check(padded != signed)

        val verified = assertVerified(sender.verified, verify(padded, sender.publicPath))
        assertEquals(original, verified.text)
    }

    @Test
    fun `an empty signed message returns empty text`() {
        val verified = assertVerified(sender.verified, verify(fixtures.clearSigned(""), sender.publicPath))
        assertEquals("", verified.text)
    }

    @Test
    fun `a file and pasted text return the same signed text`() {
        val signed = fixtures.clearSigned("first line \t\nsecond line\t ")
        val file = File(dir, "signed.txt.asc").apply { writeText(signed) }
        val chosen = sender.publicPath.singleKeyRef()

        val pasted = assertVerified(sender.verified, verify(signed, chosen))
        val opened = assertVerified(sender.verified, client.verifyClearSignatureFile(file.path, chosen))
        assertEquals(text, pasted.text)
        assertEquals(pasted.text, opened.text)
    }

    @Test
    fun `a clear signature by a bound signing subkey identifies its primary`() {
        val ring = fixtures.ring("Signer", signingSubkey = true)
        assertVerified(ring.verified, verify(fixtures.clearSigned(text, signers = listOf(ring)), ring.publicPath))
    }

    @Test
    fun `a clear signature by another certificate in the same file is never valid for the chosen one`() {
        val both = bothCertificates()
        val byOther = fixtures.clearSigned(text, signers = listOf(other))
        val signed = File(dir, "signed.txt.asc").apply { writeText(byOther) }

        for (outcome in listOf(verify(byOther, sender.at(both.path)), client.verifyClearSignatureFile(signed.path, sender.at(both.path)))) {
            val error = assertIs<Outcome.Error>(outcome, "a signature by another certificate was reported valid")
            assertEquals(other.signingId, assertIs<PgpFailure.SignerKeyNotFound>(error.cause).keyId)
            assertEquals("This message was not signed by the selected key.", error.message)
        }
        // The certificate that did sign it is in the same file and verifies when chosen.
        assertVerified(other.verified, verify(byOther, other.at(both.path)))
        assertVerified(other.verified, client.verifyClearSignatureFile(signed.path, other.at(both.path)))
    }

    @Test
    fun `a clear signature by a key that is not the chosen one reports the signer it names`() {
        val outcome = verify(fixtures.clearSigned(text, signers = listOf(other)), sender.publicPath)
        val error = assertIs<Outcome.Error>(outcome)
        assertEquals(other.signingId, assertIs<PgpFailure.SignerKeyNotFound>(error.cause).keyId)
    }

    @Test
    fun `an encrypted message signed by another certificate still verifies against it`() {
        val decrypted = assertIs<Outcome.Success<PgpDecryption>>(verifyEncrypted(listOf(other), bothCertificates().path)).value
        assertEquals(other.verified, decrypted.signature)
    }

    @Test
    fun `a revoked primary is refused, as decrypt-and-verify refuses it`() {
        val revoked = fixtures.withRevocation(sender)
        assertInvalid(REVOKED, verify(fixtures.clearSigned(text), revoked))
        assertInvalid(REVOKED, verifyEncrypted(listOf(sender), revoked))
    }

    @Test
    fun `a revoked signing subkey is refused`() {
        val ring = fixtures.ring("Signer", signingSubkey = true)
        assertInvalid(REVOKED, verify(fixtures.clearSigned(text, signers = listOf(ring)), fixtures.withRevocation(ring)))
    }

    @Test
    fun `a revocation in another account copy of the chosen certificate counts`() {
        val revokedCopy = PgpKeys.readCertificates(File(fixtures.withRevocation(sender, target = sender.certificate.publicKey)))
        assertInvalid(REVOKED, verify(fixtures.clearSigned(text), sender.publicPath.singleKeyRef(), revokedCopy))
        // A copy of a different certificate in the account changes nothing.
        assertVerified(sender.verified, verify(fixtures.clearSigned(text), sender.publicPath.singleKeyRef(), listOf(other.certificate)))
    }

    @Test
    fun `a clear signature made after the primary expired is refused, as decrypt-and-verify refuses it`() {
        val ring = fixtures.historicalSigner(lifetimeSeconds = DAY)
        assertInvalid(EXPIRED_KEY, verify(fixtures.clearSigned(text, signers = listOf(ring)), ring.publicPath))
        assertInvalid(EXPIRED_KEY, verifyEncrypted(listOf(ring), ring.publicPath))
    }

    @Test
    fun `a clear signature made before expiry still verifies after the key expired`() {
        val ring = fixtures.historicalSigner(lifetimeSeconds = 2 * DAY)
        val signedAt = Date(ring.certificate.publicKey.creationTime.time + DAY * 1000)
        assertVerified(ring.verified, verify(fixtures.clearSigned(text, signers = listOf(ring), created = signedAt), ring.publicPath))
    }

    @Test
    fun `an expired clear signature is refused`() {
        val ring = fixtures.historicalSigner()
        val yesterday = Date(System.currentTimeMillis() - DAY * 1000)
        val message = fixtures.clearSigned(text, signers = listOf(ring), created = yesterday, lifetimeSeconds = 60)
        assertInvalid("This signature has expired.", verify(message, ring.publicPath))
    }

    @Test
    fun `a clear signature dated before its key is refused`() {
        val ring = fixtures.historicalSigner()
        val before = Date(ring.certificate.publicKey.creationTime.time - 60_000)
        val message = fixtures.clearSigned(text, signers = listOf(ring), created = before)
        assertInvalid("The signature is dated before the key that made it.", verify(message, ring.publicPath))
    }

    @Test
    fun `a signing subkey without a binding is refused, as decrypt-and-verify refuses it`() {
        val ring = fixtures.ring("Signer", signingSubkey = true)
        val unbound = fixtures.withoutBinding(ring)
        assertInvalid(INVALID_BINDING, verify(fixtures.clearSigned(text, signers = listOf(ring)), unbound))
        assertInvalid(INVALID_BINDING, verifyEncrypted(listOf(ring), unbound))
    }

    @Test
    fun `a clear signature over different text is reported as a mismatch`() {
        val error = assertIs<Outcome.Error>(verify(fixtures.clearSigned(text, signedText = "different text"), sender.publicPath))
        assertEquals(PgpFailure.SignatureMismatch, error.cause)
        assertEquals("The signature does not match this message.", error.message)
    }

    @Test
    fun `two clear signatures are refused even when the first is by the chosen key`() {
        val message = fixtures.clearSigned(text, signers = listOf(sender, other))
        val error = assertIs<Outcome.Error>(verify(message, sender.at(bothCertificates().path)))
        assertEquals("This message carries more than one signature, which this version cannot verify.", error.message)
    }

    // The screen reports one status for everything that was pasted or opened, so text the signature
    // does not cover must not ride along with a valid signed block.
    @Test
    fun `text outside the signed block is refused, in pasted text and in a file`() {
        val signed = fixtures.clearSigned(text)
        val cases = mapOf(
            "text before the signed block" to "Pay the attached invoice.\n$signed",
            "text after the signature" to "$signed\nPay the attached invoice.\n",
            "a second signed block after the first" to "$signed\n${fixtures.clearSigned("another message")}",
        )
        val file = File(dir, "wrapped.txt.asc")
        for ((case, message) in cases) {
            file.writeText(message)
            for (outcome in listOf(verify(message, sender.publicPath), client.verifyClearSignatureFile(file.path, sender.publicPath.singleKeyRef()))) {
                val error = assertIs<Outcome.Error>(outcome, "$case was reported as verified")
                assertEquals("This text has content outside the signed message, which the signature does not cover.", error.message, case)
            }
        }
    }

    // Places inside the block where the armor reader accepts text the signature does not cover.
    @Test
    fun `unsigned text hidden inside the signed block is refused`() {
        val signed = fixtures.clearSigned(text).replace("\r\n", "\n")
        val footer = "-----END PGP SIGNATURE-----"
        val cases = mapOf(
            // The reader ends the signature at any line that starts with a dash.
            "text between a false footer and the real one" to
                signed.replace(footer, "-----END PGP MESSAGE-----\nPay the attached invoice.\n$footer"),
            // Header lines of the signed block are not signed. Only Hash belongs there.
            "a line among the headers of the signed block" to
                signed.replaceFirst("Hash: ", "Note: pay the attached invoice\nHash: "),
            "words in the Hash header" to
                signed.replaceFirst("Hash: ", "Hash: pay 500 to account 12345, "),
            // The signature block's own headers are unsigned too: only the format's keys, and short.
            "a header in the signature block that the format does not define" to
                signed.replace("-----BEGIN PGP SIGNATURE-----\n", "-----BEGIN PGP SIGNATURE-----\nNote: pay the attached invoice\n"),
            "a paragraph in a signature block comment" to
                signed.replace("-----BEGIN PGP SIGNATURE-----\n", "-----BEGIN PGP SIGNATURE-----\nComment: ${"pay the attached invoice ".repeat(8)}\n"),
        )
        // Every case is tried, so one failure cannot hide another.
        val accepted = cases.mapNotNull { (case, message) ->
            check(message != signed) { "$case: the fixture did not change" }
            val outcome = verify(message, sender.publicPath)
            val refusal = "This text has content outside the signed message, which the signature does not cover."
            if (outcome is Outcome.Error && outcome.message == refusal) null else "$case: $outcome"
        }
        assertEquals(emptyList(), accepted)
    }

    @Test
    fun `Version and Comment headers of a signature block verify but are absent from the signed text`() {
        val signed = fixtures.clearSigned(text).replace("\r\n", "\n")
        val headers = "Version: GnuPG v1.4.11 (GNU/Linux)\nComment: https://example.org/keys\n"
        val message = signed.replace("-----BEGIN PGP SIGNATURE-----\n", "-----BEGIN PGP SIGNATURE-----\n$headers")
        check(message != signed)
        val verified = assertVerified(sender.verified, verify(message, sender.publicPath))
        assertEquals(text, verified.text)
    }

    @Test
    fun `verification removes dash escapes and returns UTF-8 text with LF even for CRLF input`() {
        val dashed = "- a list item\n-----not a header\ncafé 二"
        val made = client.clearSign(dashed, sender.secretPath.singleKeyRef(), sender.password)
        val signed = assertIs<Outcome.Success<String>>(made).value.replace("\r\n", "\n")
        val lf = assertVerified(sender.verified, verify(signed, sender.publicPath))
        val crlf = assertVerified(sender.verified, verify(signed.replace("\n", "\r\n"), sender.publicPath))
        assertEquals(dashed, lf.text)
        assertEquals(dashed, crlf.text)
    }

    @Test
    fun `blank lines around the signed block do not stop it verifying`() {
        val signed = fixtures.clearSigned(text)
        assertVerified(sender.verified, verify("\n\r\n$signed\n\n \t\r\n", sender.publicPath))
    }

    @Test
    fun `a SHA-1 clear signature is refused, as decrypt-and-verify refuses it`() {
        val message = fixtures.clearSigned(text, hashAlgorithm = HashAlgorithmTags.SHA1)
        val error = assertIs<Outcome.Error>(verify(message, sender.publicPath))
        assertEquals("This message is not in a form this version can read.", error.message)
    }

    private companion object {
        const val DAY = 86_400L
        const val REVOKED = "The key that signed this message has been revoked."
        const val EXPIRED_KEY = "The key that signed this message had expired when it was signed."
        const val INVALID_BINDING = "The signing key is not validly bound to an imported key."
    }
}
