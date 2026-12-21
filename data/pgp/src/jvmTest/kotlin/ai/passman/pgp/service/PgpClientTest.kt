package ai.passman.pgp.service

import ai.passman.pgp.singleKeyRef
import ai.passman.pgp.BaseTest
import ai.passman.pgp.EncryptionKeyUnavailableException
import ai.passman.pgp.MessageNotSignedException
import ai.passman.pgp.NotEncryptedToKeyException
import ai.passman.pgp.SignatureMismatchException
import ai.passman.pgp.SignerKeyNotFoundException
import ai.passman.pgp.UnprotectedMessageException
import ai.passman.pgp.UnsupportedMessageException
import ai.passman.pgp.UNLOCK_FAILED_MESSAGE
import ai.passman.pgp.WrongPassphraseException
import ai.passman.pgp.toPgpOutcome
import ai.passman.pgp.unlocking
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpKeys
import ai.passman.keys.model.EDDSA
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.domain.pgp.model.UserIdAction
import com.sun.management.UnixOperatingSystemMXBean
import java.io.File
import java.lang.management.ManagementFactory
import java.nio.file.Files
import java.security.NoSuchAlgorithmException
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.SignatureSubpacketTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.junit.Assume.assumeTrue
import org.junit.Test

class PgpClientTest : BaseTest() {
    private val pgpService: PgpClient = PgpClient()

    /** Armored public + secret ring written to a temp dir. Generated per test — never committed. */
    private class KeyRingFiles(val publicPath: String, val secretPath: String)

    private fun generateKeyRingFiles(userId: String, password: String): KeyRingFiles {
        val generator = PgpKeys.createPgpKeyRingGenerator(
            userId = userId,
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = password,
        )
        val directory = Files.createTempDirectory("pgp_client_test").toFile()
        directory.deleteOnExit()
        val secret = File(directory, "secret.asc").apply { deleteOnExit() }
        val public = File(directory, "public.asc").apply { deleteOnExit() }
        PgpKeys.saveSecretKeyRingToFile(generator.generateSecretKeyRing(), secret.absolutePath)
        PgpKeys.savePublicKeyRingToFile(generator.generatePublicKeyRing(), public.absolutePath)
        return KeyRingFiles(publicPath = public.absolutePath, secretPath = secret.absolutePath)
    }

    @Test
    fun `getSecretKeyRing accepts a binary unarmored ring file`() = runTest {
        // Imports copy files verbatim, so a secret ring on disk is not guaranteed to be armored.
        val generator = PgpKeys.createPgpKeyRingGenerator(
            userId = "Binary Test <bin@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "binary-password",
        )
        val ring = generator.generateSecretKeyRing()
        val file = File.createTempFile("binary_secret_ring", ".gpg")
        try {
            file.outputStream().use { ring.encode(it) }

            val parsed = pgpService.getSecretKeyRing(file.absolutePath, "binary-password")

            assertEquals(ring.secretKey.keyID, parsed.secretKey.keyID)
        } finally {
            file.delete()
        }
    }

    @Test
    fun `test encrypt and decrypt`() = runTest {
        val original = "hello, it's mr ed"

        val keys = generateKeyRingFiles("Encrypt Test <encrypt@example.com>", "encrypt-password")
        val publicKey = keys.publicPath

        when (val outcomeSign = pgpService.encryptPgpMessage(original, publicKey.singleKeyRef())) {
            is Outcome.Success -> {
                val signed = outcomeSign.value
                println("encrypt:")
                println(signed)

                val privateKey = keys.secretPath

                val verified = pgpService.decryptPgpMessage(signed, privateKey.singleKeyRef(), "encrypt-password")
                assertTrue(verified is Outcome.Success)
                assertEquals(original, verified.value.output)
            }

            is Outcome.Error -> assertTrue(false, outcomeSign.message)
        }
    }

    /**
     * Decryption used to reassemble the plaintext line by line and then delete "the trailing
     * newline" with `deleteAt(indexOf(last()))` — which finds the FIRST occurrence of that
     * character, not the last. Every multi-line message came back with an interior newline missing,
     * silently, and an empty message threw because `last()` has nothing to return.
     */
    @Test
    fun `decrypting a multi-line message returns every line`() = runTest {
        val keys = generateKeyRingFiles("Multiline Test <multi@example.com>", "multi-password")

        for (original in listOf("a\nb", "a\nb\nc", "first\n\nthird", "single", "")) {
            val encrypted = pgpService.encryptPgpMessage(original, keys.publicPath.singleKeyRef())
            assertTrue(encrypted is Outcome.Success, "encrypt failed for ${original.replace("\n", "\\n")}")

            val decrypted = pgpService.decryptPgpMessage(encrypted.value, keys.secretPath.singleKeyRef(), "multi-password")

            assertTrue(decrypted is Outcome.Success, "decrypt failed for ${original.replace("\n", "\\n")}")
            assertEquals(
                original,
                decrypted.value.output,
                "round trip changed the message ${original.replace("\n", "\\n")}",
            )
        }
    }

    /**
     * Signing and verifying are reads. They used to `appendBytes("\n")` to the user's own file
     * first, so signing a document modified it and verifying a signed file grew it by a byte every
     * time it was checked.
     */
    @Test
    fun `signing and verifying never modify the files they are given`() = runTest {
        val keys = generateKeyRingFiles("Untouched Test <untouched@example.com>", "untouched-password")
        val directory = Files.createTempDirectory("pgp_untouched").toFile().apply { deleteOnExit() }
        val plain = File(directory, "message.txt").apply { writeText("line one\nline two") }
        val plainBefore = plain.readBytes()
        val signed = File(directory, "message.txt.asc")

        assertTrue(
            pgpService.clearSignFile(plain.absolutePath, signed.absolutePath, keys.secretPath.singleKeyRef(), "untouched-password")
                is Outcome.Success,
        )
        assertContentEquals(plainBefore, plain.readBytes(), "signing must not rewrite the document it signed")

        val signedBefore = signed.readBytes()
        assertTrue(pgpService.verifyClearSignatureFile(signed.absolutePath, keys.publicPath.singleKeyRef()) is Outcome.Success)
        assertContentEquals(signedBefore, signed.readBytes(), "verifying must not rewrite the signature it read")

        // Twice, because the old code's damage was cumulative: each verification appended a byte.
        assertTrue(pgpService.verifyClearSignatureFile(signed.absolutePath, keys.publicPath.singleKeyRef()) is Outcome.Success)
        assertContentEquals(signedBefore, signed.readBytes())

        val encrypted = File(directory, "message.txt.gpg")
        assertTrue(
            pgpService.signAndEncryptFile(
                plain.absolutePath,
                encrypted.absolutePath,
                keys.publicPath.singleKeyRef(),
                keys.secretPath.singleKeyRef(),
                "untouched-password",
            ) is Outcome.Success,
        )
        assertContentEquals(plainBefore, plain.readBytes(), "sign-and-encrypt must not rewrite its input either")
    }

    @Test
    fun `test clear sign and verify`() = runTest {
        val original = "hello, it's mr ed"

        val keys = generateKeyRingFiles("Clear Sign Test <clearsign@example.com>", "clearsign-password")
        val filepath = keys.secretPath

        when (val outcomeSign = pgpService.clearSign(original, filepath.singleKeyRef(), "clearsign-password")) {
            is Outcome.Success -> {
                val signed = outcomeSign.value
                println("signed:")
                println(signed)

                val pubFilepath = keys.publicPath

                val verified = pgpService.verifyClearSignature(signed, pubFilepath.singleKeyRef())
                println("verified: $verified")
                assertTrue(verified is Outcome.Success)
            }

            is Outcome.Error -> assertTrue(false, "Failed to clear sign: ${outcomeSign.message}")
        }
    }

    @Test
    fun `test sign encrypt and verify decrypt`() = runTest {
        val original = "hello, it's mr ed"

        val privateFile = File("src/jvmTest/resources/private.asc")
        val privateFilepath = privateFile.absolutePath

        val publicFile = File("src/jvmTest/resources/public.asc")
        val publicFilePath = publicFile.absolutePath

        when (val outcomeSign = pgpService.signAndEncrypt(original, publicFilePath.singleKeyRef(), privateFilepath.singleKeyRef(), "password")) {
            is Outcome.Success -> {
                val signed = outcomeSign.value
                println("signed:")
                println(signed)

                val verified = pgpService.verifyAndDecrypt(signed, privateFilepath.singleKeyRef(), "password", listOf(publicFilePath))
                assertTrue(verified is Outcome.Success)
                assertEquals(original, verified.value.output)
            }

            is Outcome.Error -> assertTrue(false, "Failed to clear sign")
        }
    }

    @Test
    fun `test sign`() = runTest {
        val original = "hello, it's mr ed"

        val privateFile = File("src/jvmTest/resources/private.asc")
        val privateFilepath = privateFile.absolutePath

        when (val outcomeSign = pgpService.sign(original, privateFilepath.singleKeyRef(), "password", true, "SHA256")) {
            is Outcome.Success -> {
                val signed = outcomeSign.value
                println("signed:")
                println(signed)

                val publicFile = File("src/jvmTest/resources/public.asc")
                val publicFilepath = publicFile.absolutePath

                val verified = pgpService.verifySignature(signed, publicFilepath)

                println("verified: $verified")
                assertTrue(verified is Outcome.Success)
            }

            is Outcome.Error -> assertTrue(false, "Failed to clear sign")
        }
    }

    @Test
    fun `a file round trips through encrypt and decrypt`() = runTest {
        val keys = generateKeyRingFiles("File Round Trip <file@example.com>", "file-password")
        val directory = Files.createTempDirectory("pgp_file_round_trip").toFile()
        val source = File(directory, "notes.txt").apply { writeText("line one\nline two\n") }
        val encrypted = File(directory, "notes.pgp")
        val decrypted = File(directory, "notes_out.txt")

        assertTrue(pgpService.encryptPgpFile(source.absolutePath, encrypted.absolutePath, keys.publicPath.singleKeyRef()) is Outcome.Success)
        val outcome = pgpService.decryptPgpFile(encrypted.absolutePath, decrypted.absolutePath, keys.secretPath.singleKeyRef(), "file-password")

        assertTrue(outcome is Outcome.Success, "decrypt failed: $outcome")
        assertEquals(decrypted.absolutePath, outcome.value.output)
        assertEquals(source.readText(), decrypted.readText())
        directory.deleteRecursively()
    }

    @Test
    fun `encryptPgpFile closes its output on every call`() {
        assumeTrue(File.separatorChar == '/')
        val os = ManagementFactory.getOperatingSystemMXBean()
        assumeTrue(os is UnixOperatingSystemMXBean)
        val unix = os as UnixOperatingSystemMXBean
        val dir = Files.createTempDirectory("pgp-encrypt-descriptors").toFile()
        try {
            val recipient = PgpMessageFixtures(dir).recipient.publicPath.singleKeyRef()
            val source = File(dir, "notes.txt").apply { writeText("small file\n") }
            val encrypted = File(dir, "notes.asc")

            // GC can close leaked streams and make this pass, never fail. Run it alone for a reliable count.
            val before = unix.openFileDescriptorCount
            repeat(64) {
                assertIs<Outcome.Success<String>>(pgpService.encryptPgpFile(source.path, encrypted.path, recipient))
            }
            val growth = unix.openFileDescriptorCount - before

            assertTrue(growth < 32, "64 encryptions grew the open descriptor count by $growth")
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `a tampered file leaves no plaintext at the output path`() = runTest {
        // The literal packet streams out before the MDC over it can be checked, so a decrypt that
        // fails integrity has already written attacker-influenced bytes somewhere. Not here.
        val marker = "TOP-SECRET-MARKER"
        val keys = generateKeyRingFiles("Tamper Test <tamper@example.com>", "tamper-password")
        val directory = Files.createTempDirectory("pgp_tamper_test").toFile()
        val source = File(directory, "secret.txt").apply { writeText(("$marker\n").repeat(400)) }
        val encrypted = File(directory, "secret.pgp")
        val decrypted = File(directory, "secret_out.txt")

        assertTrue(pgpService.encryptPgpFile(source.absolutePath, encrypted.absolutePath, keys.publicPath.singleKeyRef()) is Outcome.Success)
        encrypted.writeText(tamperWithArmoredBody(encrypted.readText()))

        val outcome = pgpService.decryptPgpFile(encrypted.absolutePath, decrypted.absolutePath, keys.secretPath.singleKeyRef(), "tamper-password")

        assertTrue(outcome is Outcome.Error, "a tampered message must not decrypt: $outcome")
        assertTrue(!decrypted.exists(), "unauthenticated plaintext was published to the output path")
        assertEquals(
            emptyList(),
            directory.listFiles().orEmpty().map { it.name }.filter { it.endsWith(".tmp") },
            "the staged plaintext must be deleted on failure",
        )
        directory.deleteRecursively()
    }

    // The LAST body line, not the middle: on a body this short a middle flip lands in the PKESK,
    // where the decrypt fails before it streams anything and the publish is never exercised.
    private fun tamperWithArmoredBody(armored: String): String {
        val lines = armored.lines().toMutableList()
        val target = lines.indices.last { lines[it].length > 40 && !lines[it].startsWith("-----") }
        val line = lines[target]
        val at = line.length / 2
        lines[target] = line.substring(0, at) + (if (line[at] == 'A') 'B' else 'A') + line.substring(at + 1)
        return lines.joinToString("\n")
    }

    @Test
    fun `decrypting with the wrong passphrase reports WrongPassword`() = runTest {
        val keys = generateKeyRingFiles("Unlock Test <unlock@example.com>", "right-password")
        val encrypted = assertIs<Outcome.Success<String>>(pgpService.encryptPgpMessage("secret", keys.publicPath.singleKeyRef()))

        val outcome = pgpService.decryptPgpMessage(encrypted.value, keys.secretPath.singleKeyRef(), "wrong-password")

        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(outcome).cause)
    }

    @Test
    fun `clear signing with the wrong passphrase reports WrongPassword`() = runTest {
        val keys = generateKeyRingFiles("Sign Test <sign@example.com>", "right-password")

        val outcome = pgpService.clearSign("a document", keys.secretPath.singleKeyRef(), "wrong-password")

        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(outcome).cause)
    }

    @Test
    fun `signing and encrypting with the wrong passphrase reports WrongPassword`() = runTest {
        val keys = generateKeyRingFiles("SignEnc Test <se@example.com>", "right-password")

        val outcome = pgpService.signAndEncrypt("a document", keys.publicPath.singleKeyRef(), keys.secretPath.singleKeyRef(), "nope")

        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(outcome).cause)
    }

    // Why #116's filed fix was refused: it would tell the holder of a tampered message they mistyped.
    @Test
    fun `a tampered message is not reported as a wrong passphrase`() = runTest {
        val keys = generateKeyRingFiles("Tamper Test <tamper@example.com>", "right-password")
        val encrypted = assertIs<Outcome.Success<String>>(
            pgpService.encryptPgpMessage("a message worth protecting", keys.publicPath.singleKeyRef())
        ).value
        val body = encrypted.lines().first { it.length > 40 && !it.startsWith("-----") }
        val tampered = encrypted.replace(body, body.take(20) + "AAAA" + body.drop(24))

        val outcome = pgpService.decryptPgpMessage(tampered, keys.secretPath.singleKeyRef(), "right-password")

        val cause = assertIs<Outcome.Error>(outcome).cause
        assertNotEquals(PgpFailure.WrongPassword, cause)
        assertEquals(PgpFailure.DecryptFailure, cause)
    }

    // Characterisation, not endorsement: BouncyCastle itself raises the same failure for some
    // corruption as for a mistyped passphrase, so no verdict could tell a user which one happened.
    @Test
    fun `a damaged secret ring can be indistinguishable from a wrong passphrase`() = runTest {
        val keys = generateKeyRingFiles("Damaged Test <damaged@example.com>", "right-password")
        val good = PgpKeys.loadSecretKeyRing(keys.secretPath).encoded

        val mistyped = assertFailsWith<WrongPassphraseException> {
            PgpKeys.getSecretKeyRing(good, "wrong-password")
        }
        val damaged = assertFailsWith<WrongPassphraseException> {
            PgpKeys.getSecretKeyRing(ringDamagedLike(good, mistyped.cause?.message), "right-password")
        }

        assertEquals(mistyped.cause?.message, damaged.cause?.message)
        assertEquals(UNLOCK_FAILED_MESSAGE, damaged.message)
    }

    // The wording has to come from this module, or a log would say which corruption site was hit.
    @Test
    fun `the unlock failure does not repeat what BouncyCastle called the corruption`() {
        val thrown = assertFailsWith<WrongPassphraseException> {
            unlocking { throw PGPException("checksum mismatch in checksum of 20 bytes") }
        }

        assertEquals(UNLOCK_FAILED_MESSAGE, thrown.message)
        assertEquals("checksum mismatch in checksum of 20 bytes", thrown.cause?.message)
    }

    /** A single-byte flip whose unlock fails with BouncyCastle's [causeMessage]; other flips word it differently. */
    private fun ringDamagedLike(good: ByteArray, causeMessage: String?): ByteArray {
        for (i in good.indices) {
            val candidate = good.copyOf()
            candidate[i] = (candidate[i].toInt() xor 0xFF).toByte()
            val thrown = runCatching { PgpKeys.getSecretKeyRing(candidate, "right-password") }.exceptionOrNull()
            if (thrown is WrongPassphraseException && thrown.cause?.message == causeMessage) return candidate
        }
        error("no single-byte flip failed the unlock the way a mistyped passphrase does")
    }

    @Test
    fun `a subkey under another passphrase fails the password change as a wrong passphrase`() {
        val keys = generateKeyRingFiles("Subkey Test <subkey@example.com>", "right-password")
        val ring = PgpKeys.loadSecretKeyRing(keys.secretPath)
        val mixed = ring.secretKeys.asSequence().map { key ->
            if (key.isMasterKey) key else PGPSecretKey.copyWithNewPassword(
                key,
                BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider())
                    .build("right-password".toCharArray()),
                PgpKeys.createSecretKeyEncryptor("subkey-password".toCharArray()),
            )
        }.toList()
        PgpKeys.saveSecretKeyRingToFile(PGPSecretKeyRing(mixed), keys.secretPath)

        assertFailsWith<WrongPassphraseException> {
            pgpService.changePassword(keyPairAt(keys.secretPath), "right-password", "new-password")
        }
    }

    @Test
    fun `changePassword changes only the second secret ring in a binary collection`() =
        changeSecondPassword()

    @Test
    fun `changePassword changes only the second secret ring in an armored collection`() =
        changeSecondPassword(armored = true)

    @Test
    fun `changePassword preserves a public ring alongside two secret rings`() =
        changeSecondPassword(includePublic = true)

    @Test
    fun `a wrong old passphrase leaves the entire collection untouched`() =
        changeSecondPassword(wrongPassword = true)

    @Test
    fun `changePassword refuses an unseen second armor block or trailing data before writing`() {
        val dir = Files.createTempDirectory("pgp-trailing").toFile()
        try {
            val fixtures = PgpMessageFixtures(dir)
            val ring = fixtures.sender
            val original = File(ring.secretPath).readBytes()
            val file = File(dir, "collection.asc")
            val selected = keyPairAt(file.path, ring)
            for (tail in listOf(File(fixtures.other.secretPath).readBytes(), "trailing".toByteArray())) {
                val bytes = original + tail
                file.writeBytes(bytes)
                val failure = assertFailsWith<PGPException> {
                    pgpService.changePassword(selected, ring.password, "new")
                }
                assertEquals("Cannot change the passphrase safely. The key file was left unchanged.", failure.message)
                assertTrue(bytes.contentEquals(file.readBytes()))
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `changePassword refuses a stale fingerprint even for a single secret ring`() {
        val dir = Files.createTempDirectory("pgp-stale").toFile()
        try {
            val fixtures = PgpMessageFixtures(dir)
            val file = File(fixtures.sender.secretPath)
            val before = file.readBytes()
            assertFailsWith<PGPException> {
                pgpService.changePassword(keyPairAt(file.path, fixtures.other), fixtures.sender.password, "new")
            }
            assertTrue(before.contentEquals(file.readBytes()))
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun changeSecondPassword(
        armored: Boolean = false,
        includePublic: Boolean = false,
        wrongPassword: Boolean = false,
    ) {
        val dir = Files.createTempDirectory("pgp-password").toFile()
        try {
            val fixtures = PgpMessageFixtures(dir)
            val a = fixtures.sender
            val b = fixtures.ring("Second", password = a.password)
            val first = PgpKeys.loadSecretKeyRing(a.secretPath)
            val second = PgpKeys.loadSecretKeyRing(b.secretPath)
            val extra = if (includePublic) fixtures.other.certificate.encoded else byteArrayOf()
            val packets = first.encoded + second.encoded + extra
            val file = File(dir, if (armored) "keys.asc" else "keys.pgp")
            if (armored) {
                file.outputStream().use { out -> ArmoredOutputStream(out).use { it.write(packets) } }
            } else {
                file.writeBytes(packets)
            }
            val selected = keyPairAt(file.path, b)
            if (wrongPassword) {
                val before = file.readBytes()
                assertFailsWith<WrongPassphraseException> { pgpService.changePassword(selected, "wrong", "new") }
                assertTrue(before.contentEquals(file.readBytes()), "failed edit changed the file")
                return
            }

            pgpService.changePassword(selected, b.password, "new")

            val result = file.inputStream().use { PGPUtil.getDecoderStream(it).readBytes() }
            val rings = JcaPGPObjectFactory(result).asSequence().filterIsInstance<PGPSecretKeyRing>().toList()
            assertEquals(2, rings.size)
            val (unchanged, changed) = rings
            assertTrue(changed.toCertificate().encoded.contentEquals(second.toCertificate().encoded))
            // Compare the actual packets, including the unselected ring's original encoding.
            assertTrue(result.contentEquals(first.encoded + changed.encoded + extra), "unselected packets changed")
            for (key in unchanged.secretKeys) PgpKeys.getPrivateKey(key, a.password)
            for (key in changed.secretKeys) {
                PgpKeys.getPrivateKey(key, "new")
                assertFailsWith<WrongPassphraseException> { PgpKeys.getPrivateKey(key, b.password) }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `adding a user id leaves signing flags on the original identity in force`() {
        val dir = Files.createTempDirectory("pgp-signing-id").toFile()
        try {
            // The original certification is a week old, so the added one is strictly newer.
            val ring = PgpMessageFixtures(dir).historicalSigner(primaryFlags = KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA)
            val signer = ring.secretPath.singleKeyRef()
            val original = ring.certificate.publicKey.signatures.asSequence().single()
            val id = "Added <added@example.com>"
            pgpService.modifyUserId(keyPairAt(ring.secretPath, ring), id, ring.password, UserIdAction.ADD)
            for (primary in listOf(PgpKeys.loadSecretKeyRing(signer).publicKey, PgpKeys.loadPublicKeyRing(ring.publicPath).publicKey)) {
                val added = primary.getSignaturesForID(id).asSequence().single()
                assertTrue(added.creationTime.after(original.creationTime))
                assertFalse(added.hashedSubPackets.hasSubpacket(SignatureSubpacketTags.KEY_FLAGS))
                assertEquals(2, with(PgpHelper) { primary.selfCertifications().count() })
            }
            assertEquals(ring.signingId, PgpKeys.readSecretKey(signer).keyID)
            assertTrue(PgpKeys.readSecretKey(signer).isMasterKey)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `an added user id carries the key's expiry`() {
        val dir = Files.createTempDirectory("pgp-user-id-expiry").toFile()
        try {
            val lifetime = 30 * 86_400L
            val ring = PgpMessageFixtures(dir).historicalSigner(lifetimeSeconds = lifetime, rsa = true)
            val id = "Added <added@example.com>"
            pgpService.modifyUserId(keyPairAt(ring.secretPath, ring), id, ring.password, UserIdAction.ADD)
            for (primary in listOf(PgpKeys.loadSecretKeyRing(ring.secretPath).publicKey, PgpKeys.loadPublicKeyRing(ring.publicPath).publicKey)) {
                val added = primary.getSignaturesForID(id).asSequence().single()
                assertEquals(lifetime, added.hashedSubPackets.keyExpirationTime)
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `adding a user id cannot silently extend an expired primary`() {
        val dir = Files.createTempDirectory("pgp-user-id").toFile()
        try {
            val ring = PgpMessageFixtures(dir).historicalSigner(lifetimeSeconds = 86_400, rsa = true)
            val recipient = ring.publicPath.singleKeyRef()
            assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(recipient) }
            val id = "Added <added@example.com>"
            pgpService.modifyUserId(keyPairAt(ring.secretPath, ring), id, ring.password, UserIdAction.ADD)
            val primary = PgpKeys.loadPublicKeyRing(ring.publicPath).publicKey
            assertTrue(primary.userIDs.asSequence().contains(id))
            assertEquals(2, with(PgpHelper) { primary.selfCertifications().count() })
            assertFailsWith<EncryptionKeyUnavailableException> { PgpKeys.readPublicKey(recipient) }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `an algorithm this build cannot load is not reported as a wrong passphrase`() {
        val stripped = PGPException("Exception decrypting key", NoSuchAlgorithmException("no such provider"))

        val thrown = assertFailsWith<PGPException> { unlocking { throw stripped } }

        assertFalse(thrown is WrongPassphraseException)
        val outcome = thrown.toPgpOutcome("failed to decrypt message", PgpFailure.DecryptFailure)
        assertEquals(PgpFailure.DecryptFailure, outcome.cause)
    }

    @Test
    fun `wrapped decrypt failures keep their app messages and typed causes`() {
        val fallback = PgpFailure.DecryptAndVerifyFailure
        val missing = SignerKeyNotFoundException(42L).toPgpOutcome("fallback", fallback)
        assertEquals(42L, assertIs<PgpFailure.SignerKeyNotFound>(missing.cause).keyId)
        assertEquals(
            "No imported key matches the signature's key ID 000000000000002A. " +
                "Import the sender's public key to verify, or use Decrypt to read it unverified.",
            missing.message,
        )

        val cases = listOf(
            SignatureMismatchException() to PgpFailure.SignatureMismatch,
            MessageNotSignedException() to PgpFailure.MessageNotSigned,
            NotEncryptedToKeyException() to PgpFailure.NotEncryptedToKey,
            UnprotectedMessageException() to fallback,
            UnsupportedMessageException(UnsupportedMessageException.Reason.MULTIPLE_SIGNATURES) to fallback,
            UnsupportedMessageException(UnsupportedMessageException.Reason.UNSUPPORTED_FORMAT) to fallback,
        )
        for ((problem, cause) in cases) {
            val wrapped = PGPException("provider detail", problem)
            assertEquals(Outcome.Error(problem.userMessage, cause), wrapped.toPgpOutcome("fallback", fallback))
        }
    }

    @Test
    fun `unlock failure takes priority over a nested message failure`() {
        val thrown = WrongPassphraseException(SignatureMismatchException())
        val outcome = thrown.toPgpOutcome("fallback", PgpFailure.DecryptAndVerifyFailure)
        assertEquals(Outcome.Error(UNLOCK_FAILED_MESSAGE, PgpFailure.WrongPassword), outcome)
    }

    private fun keyPairAt(secretPath: String, ring: PgpMessageFixtures.Ring? = null): PgpKeyPair {
        val key = PgpKey(
            fileName = File(secretPath).name,
            path = secretPath,
            type = PgpKeyType.Secret,
            keyId = ring?.certificate?.publicKey?.keyID ?: 0,
            creationTime = 0,
            expirationTime = null,
            isRevoked = false,
            algorithm = "EDDSA",
            bitStrength = 256,
            userIds = emptyList(),
            fingerprint = ring?.verified?.primaryFingerprint.orEmpty(),
            isMaster = true,
            isSigningKey = true,
            isEncryptionKey = false,
        )
        val public = key.copy(type = PgpKeyType.Public, path = ring?.publicPath ?: secretPath)
        return PgpKeyPair(publicKey = public, secretKey = key)
    }
}
