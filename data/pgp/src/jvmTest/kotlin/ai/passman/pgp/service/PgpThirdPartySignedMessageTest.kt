package ai.passman.pgp.service

import ai.passman.pgp.singleKeyRef
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.pgp.service.PgpMessageFixtures.Layout
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpEncryptionKeys
import ai.passman.pgp.utils.PgpKeys
import java.io.File
import java.nio.file.Files
import java.util.Date
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import org.bouncycastle.bcpg.sig.KeyFlags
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
        val result = assertIs<Outcome.Success<PgpDecryption>>(outcome, (outcome as? Outcome.Error)?.message).value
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
    fun `verify accepts an old subkey signature after replacing the binding and self-certification`() {
        verifyAfterRenewal(withSubkey = true)
    }

    @Test
    fun `verify accepts an old primary signature after replacing its only self-certification`() {
        verifyAfterRenewal(withSubkey = false)
    }

    private fun verifyAfterRenewal(withSubkey: Boolean) {
        val primary = fixtures.datedKey()
        val created = primary.publicKey.creationTime
        val subkey = if (withSubkey) fixtures.datedKey(created = created) else null
        val original = fixtures.historicalSigner(lifetimeSeconds = 6 * DAY, key = primary, signingSubkey = subkey)
        val signedAt = Date(created.time + 2 * DAY * 1000)
        val message = fixtures.message(text, signers = listOf(original), created = signedAt)
        assertDecryption(verify(message, listOf(original.publicPath)), text, original.verified)

        val renewedAt = Date(created.time + 4 * DAY * 1000)
        val renewed = fixtures.historicalSigner(
            lifetimeSeconds = 14 * DAY, key = primary, signingSubkey = subkey, certifiedAt = renewedAt,
        )
        val certificate = PgpKeys.loadPublicKeyRing(renewed.publicPath)
        val key = certificate.publicKey
        val id = key.userIDs.asSequence().single()
        val certification = key.getSignaturesForID(id).asSequence().single()
        assertEquals(renewedAt, certification.creationTime)
        certification.init(JcaPGPContentVerifierBuilderProvider().setProvider(PgpHelper.BOUNCY_PROVIDER), key)
        check(certification.verifyCertification(id, key))
        if (subkey != null) {
            val signer = certificate.getPublicKey(original.signingId)
            val binding = signer.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().single()
            assertEquals(renewedAt, binding.creationTime)
            check(fixtures.verifiesBinding(binding, key, signer))
            val back = binding.hashedSubPackets.embeddedSignatures.single()
            assertEquals(PGPSignature.PRIMARYKEY_BINDING, back.signatureType)
            assertEquals(renewedAt, back.creationTime)
            back.init(JcaPGPContentVerifierBuilderProvider().setProvider(PgpHelper.BOUNCY_PROVIDER), signer)
            check(back.verifyCertification(key, signer))
        }
        assertDecryption(verify(message, listOf(renewed.publicPath)), text, original.verified)
    }

    @Test
    fun `a renewed binding cannot cover a gap after the previous binding expired`() {
        val primary = fixtures.datedKey()
        val created = primary.publicKey.creationTime
        val subkey = fixtures.datedKey(created = created)
        val original = fixtures.historicalSigner(key = primary, signingSubkey = subkey, bindingLifetimeSeconds = DAY)
        val old = File(directory, "old.pgp").apply { writeBytes(original.certificate.encoded) }
        val message = fixtures.message(text, signers = listOf(original), created = Date(created.time + 2 * DAY * 1000))
        val renewed = fixtures.historicalSigner(
            key = primary, signingSubkey = subkey, certifiedAt = Date(created.time + 4 * DAY * 1000),
        )

        assertInvalid(verify(message, listOf(old.path, renewed.publicPath)), invalidBinding)
    }

    @Test
    fun `a replacement binding and its back signature must both be live at verification`() {
        val primary = fixtures.datedKey()
        val created = primary.publicKey.creationTime
        val subkey = fixtures.datedKey(created = created)
        val original = fixtures.historicalSigner(key = primary, signingSubkey = subkey)
        val message = fixtures.message(text, signers = listOf(original), created = Date(created.time + 2 * DAY * 1000))

        fun checkReplacement(day: Long, bindingLifetime: Long = 0, backLifetime: Long = 0) {
            val renewed = fixtures.historicalSigner(
                key = primary, signingSubkey = subkey, certifiedAt = Date(created.time + day * DAY * 1000),
                bindingLifetimeSeconds = bindingLifetime, backSignatureLifetimeSeconds = backLifetime,
            )
            assertInvalid(verify(message, listOf(renewed.publicPath)), invalidBinding)
        }

        // The key was created seven days ago. Only the replacement is available.
        checkReplacement(day = 4, bindingLifetime = DAY)
        checkReplacement(day = 4, backLifetime = DAY)
        checkReplacement(day = 8)
    }

    @Test
    fun `verify respects a later certificate stating the key expired before signing`() {
        val primary = fixtures.datedKey()
        val created = primary.publicKey.creationTime.time
        val original = fixtures.historicalSigner(key = primary)
        val message = fixtures.message(text, signers = listOf(original), created = Date(created + 2 * DAY * 1000))
        // Keep the older, permissive copy so a historical-only lookup would accept the message.
        val old = File(directory, "old.pgp").apply { writeBytes(original.certificate.encoded) }
        val current = fixtures.historicalSigner(key = primary, certifiedAt = Date(created + 4 * DAY * 1000), lifetimeSeconds = DAY)
        assertInvalid(verify(message, listOf(old.path, current.publicPath)), expiredKey)
    }

    @Test
    fun `a lapsed newest certification cannot lift the current expiry cutoff`() {
        val primary = fixtures.datedKey()
        val created = primary.publicKey.creationTime.time
        val original = fixtures.historicalSigner(key = primary)
        val message = fixtures.message(text, signers = listOf(original), created = Date(created + 2 * DAY * 1000))
        val old = File(directory, "old.pgp").apply { writeBytes(original.certificate.encoded) }
        // Still live: the key expired one day after creation, before the document was signed.
        val cutoff = fixtures.historicalSigner(key = primary, certifiedAt = Date(created + 3 * DAY * 1000), lifetimeSeconds = DAY)
        val cutoffFile = File(directory, "cutoff.pgp").apply { writeBytes(cutoff.certificate.encoded) }
        // Newest, without the cutoff, but its own signature lapsed on day 5.
        val lapsed = fixtures.historicalSigner(
            key = primary, certifiedAt = Date(created + 4 * DAY * 1000), certificationLifetimeSeconds = DAY,
        )
        assertInvalid(verify(message, listOf(old.path, cutoffFile.path, lapsed.publicPath)), expiredKey)
    }

    @Test
    fun `a lapsed newest certification cannot impose its expiry cutoff`() {
        val primary = fixtures.datedKey()
        val created = primary.publicKey.creationTime.time
        val original = fixtures.historicalSigner(key = primary)
        val message = fixtures.message(text, signers = listOf(original), created = Date(created + 2 * DAY * 1000))
        val old = File(directory, "old.pgp").apply { writeBytes(original.certificate.encoded) }
        val lapsed = fixtures.historicalSigner(
            key = primary, certifiedAt = Date(created + 4 * DAY * 1000), lifetimeSeconds = DAY,
            certificationLifetimeSeconds = DAY,
        )
        assertDecryption(verify(message, listOf(old.path, lapsed.publicPath)), text, original.verified)
    }

    @Test
    fun `a signer whose primary has no verified self-certification is not verified`() {
        val primary = fixtures.datedKey()
        val subkey = fixtures.datedKey(created = primary.publicKey.creationTime)
        for (signingSubkey in listOf(null, subkey)) {
            val ring = fixtures.historicalSigner(key = primary, signingSubkey = signingSubkey)
            val message = fixtures.message(text, signers = listOf(ring))
            assertDecryption(verify(message, listOf(ring.publicPath)), text, ring.verified)
            val broken = fixtures.withoutValidSelfCertification(ring)
            assertEquals(0, with(PgpHelper) { broken.certificate.publicKey.selfCertifications().count() })
            assertInvalid(verify(message, listOf(broken.publicPath)), invalidBinding)
        }
    }

    @Test
    fun `an older secret ring cannot restore a revoked user id's expiry for encryption or verification`() {
        val flags = KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA or KeyFlags.ENCRYPT_COMMS
        val original = fixtures.historicalSigner(rsa = true, primaryFlags = flags, lifetimeSeconds = 2 * DAY)
        val refreshed = fixtures.withSecondUserId(original, revokeFirst = true) {
            setKeyFlags(true, flags)
            setKeyExpirationTime(false, 30 * DAY)
        }
        val signedAt = Date(original.certificate.publicKey.creationTime.time + 6 * DAY * 1000)
        val message = fixtures.message(text, signers = listOf(original), created = signedAt)
        val olderCopy = PgpKeys.readCertificates(File(original.secretPath))
        val encrypted = client.encryptPgpMessage(
            text, refreshed.publicPath.singleKeyRef(), PgpEncryptionKeys(secretCertificates = olderCopy),
        )
        val verified = verify(message, listOf(original.secretPath, refreshed.publicPath))

        // Report both failures even when the old expiry blocks encryption.
        val failures = listOfNotNull(
            (encrypted as? Outcome.Error)?.let { "Encryption: ${it.message}" },
            (verified as? Outcome.Error)?.let { "Verification: ${it.message}" },
        )
        assertEquals(emptyList(), failures)
        assertDecryption(decrypt(assertIs<Outcome.Success<String>>(encrypted).value, original), text, PgpSignatureStatus.Unsigned)
        assertDecryption(verified, text, original.verified)
    }

    @Test
    fun `verify accepts a primary with one lapsed and one live user id certification`() {
        val original = fixtures.historicalSigner(certificationLifetimeSeconds = 5 * DAY)
        val signer = fixtures.withSecondUserId(original)
        val signedAt = Date(signer.certificate.publicKey.creationTime.time + 6 * DAY * 1000)
        val message = fixtures.message(text, signers = listOf(signer), created = signedAt)

        assertDecryption(verify(message, listOf(signer.publicPath)), text, signer.verified)
    }

    @Test
    fun `verify refuses a primary when all user id certifications lapsed before signing`() {
        val original = fixtures.historicalSigner(certificationLifetimeSeconds = 5 * DAY)
        val signer = fixtures.withSecondUserId(original) { setSignatureExpirationTime(false, DAY) }
        val signedAt = Date(signer.certificate.publicKey.creationTime.time + 6 * DAY * 1000)
        val message = fixtures.message(text, signers = listOf(signer), created = signedAt)

        assertInvalid(verify(message, listOf(signer.publicPath)), "This signature has expired.")
    }

    @Test
    fun `a user id added after signing cannot cover a gap after the first certification expired`() {
        val (message, signer) = messageBeforeSecondUserId(firstLifetimeSeconds = 7 * DAY)
        assertInvalid(verify(message, listOf(signer.publicPath)), "This signature has expired.")
    }

    @Test
    fun `a user id added after signing preserves verification when the first certification was live`() {
        val (message, signer) = messageBeforeSecondUserId(firstLifetimeSeconds = 0)
        assertDecryption(verify(message, listOf(signer.publicPath)), text, signer.verified)
    }

    private fun messageBeforeSecondUserId(firstLifetimeSeconds: Long): Pair<String, PgpMessageFixtures.Ring> {
        val primary = fixtures.datedKey(created = Date(System.currentTimeMillis() - 30 * DAY * 1000))
        fun day(number: Long) = Date(primary.publicKey.creationTime.time + number * DAY * 1000)

        val original = fixtures.historicalSigner(
            key = primary, certifiedAt = day(1), certificationLifetimeSeconds = firstLifetimeSeconds,
        )
        val message = fixtures.message(text, signers = listOf(original), created = day(10))
        val refreshed = fixtures.withSecondUserId(original) { setSignatureCreationTime(false, day(20)) }
        return message to refreshed
    }

    @Test
    fun `a revoked user id's old expiry does not invalidate a signer renewed on another id`() {
        val ring = fixtures.renewedAfterRevokedUserId()
        val message = fixtures.message(text, signers = listOf(ring))
        assertDecryption(verify(message, listOf(ring.publicPath)), text, ring.verified)
    }

    @Test
    fun `a revoked public-only subkey in a secret copy invalidates the signer`() {
        val ring = fixtures.ring("Signer", signingSubkey = true)
        val message = fixtures.message(text, signers = listOf(ring))
        val copy = fixtures.secretCopyWithPublicOnly(ring, ring.candidate.key)
        assertInvalid(verify(message, listOf(ring.publicPath, copy)), revoked)
    }

    @Test
    fun `a public-only subkey in a secret ring is not itself a signer candidate`() {
        val ring = fixtures.ring("Signer", signingSubkey = true)
        val message = fixtures.message(text, signers = listOf(ring))
        val copy = fixtures.secretCopyWithPublicOnly(ring, ring.candidate.key, revoked = false)
        val error = assertIs<Outcome.Error>(verify(message, listOf(copy)))
        assertEquals(ring.signingId, assertIs<PgpFailure.SignerKeyNotFound>(error.cause).keyId)
    }

    @Test
    fun `a later self-certification cannot validate a signature made before key creation`() {
        val primary = fixtures.datedKey()
        val signer = fixtures.historicalSigner(key = primary)
        val before = Date(primary.publicKey.creationTime.time - 60_000)
        val message = fixtures.message(text, signers = listOf(signer), created = before)
        val renewed = fixtures.historicalSigner(key = primary, certifiedAt = Date())
        assertInvalid(verify(message, listOf(renewed.publicPath)), "The signature is dated before the key that made it.")
    }

    @Test
    fun `a later self-certification cannot override a verified primary revocation`() {
        val primary = fixtures.datedKey()
        val signer = fixtures.historicalSigner(key = primary)
        val signedAt = Date(primary.publicKey.creationTime.time + DAY * 1000)
        val message = fixtures.message(text, signers = listOf(signer), created = signedAt)
        val renewed = fixtures.historicalSigner(key = primary, certifiedAt = Date())
        assertInvalid(verify(message, listOf(fixtures.withRevocation(renewed))), revoked)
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

    private companion object {
        const val DAY = 86_400L
    }
}
