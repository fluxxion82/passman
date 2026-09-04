package ai.passman.pgp.service

import ai.passman.pgp.BaseTest
import ai.passman.pgp.utils.PgpKeys
import ai.passman.keys.model.EDDSA
import ai.passman.domain.base.model.Outcome
import java.io.File
import java.nio.file.Files
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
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

        when (val outcomeSign = pgpService.encryptPgpMessage(original, publicKey)) {
            is Outcome.Success -> {
                val signed = outcomeSign.value
                println("encrypt:")
                println(signed)

                val privateKey = keys.secretPath

                val verified = pgpService.decryptPgpMessage(signed, privateKey, "encrypt-password")
                println("decrypt: $verified")
                assertTrue(verified is Outcome.Success)
                // assertEquals(original, verified)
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
            val encrypted = pgpService.encryptPgpMessage(original, keys.publicPath)
            assertTrue(encrypted is Outcome.Success, "encrypt failed for ${original.replace("\n", "\\n")}")

            val decrypted = pgpService.decryptPgpMessage(encrypted.value, keys.secretPath, "multi-password")

            assertTrue(decrypted is Outcome.Success, "decrypt failed for ${original.replace("\n", "\\n")}")
            assertEquals(
                original,
                decrypted.value,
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
            pgpService.clearSignFile(plain.absolutePath, signed.absolutePath, keys.secretPath, "untouched-password")
                is Outcome.Success,
        )
        assertContentEquals(plainBefore, plain.readBytes(), "signing must not rewrite the document it signed")

        val signedBefore = signed.readBytes()
        assertTrue(pgpService.verifyClearSignatureFile(signed.absolutePath, keys.publicPath) is Outcome.Success)
        assertContentEquals(signedBefore, signed.readBytes(), "verifying must not rewrite the signature it read")

        // Twice, because the old code's damage was cumulative: each verification appended a byte.
        assertTrue(pgpService.verifyClearSignatureFile(signed.absolutePath, keys.publicPath) is Outcome.Success)
        assertContentEquals(signedBefore, signed.readBytes())

        val encrypted = File(directory, "message.txt.gpg")
        assertTrue(
            pgpService.signAndEncryptFile(
                plain.absolutePath,
                encrypted.absolutePath,
                keys.publicPath,
                keys.secretPath,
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

        when (val outcomeSign = pgpService.clearSign(original, filepath, "clearsign-password")) {
            is Outcome.Success -> {
                val signed = outcomeSign.value
                println("signed:")
                println(signed)

                val pubFilepath = keys.publicPath

                val verified = pgpService.verifyClearSignature(signed, pubFilepath)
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

        when (val outcomeSign = pgpService.signAndEncrypt(original, publicFilePath, privateFilepath, "password")) {
            is Outcome.Success -> {
                val signed = outcomeSign.value
                println("signed:")
                println(signed)

                val verified = pgpService.verifyAndDecrypt(signed, privateFilepath, "password", publicFilePath)
                println("verified: $verified")
                assertTrue(verified is Outcome.Success)
            }

            is Outcome.Error -> assertTrue(false, "Failed to clear sign")
        }
    }

    @Test
    fun `test sign`() = runTest {
        val original = "hello, it's mr ed"

        val privateFile = File("src/jvmTest/resources/private.asc")
        val privateFilepath = privateFile.absolutePath

        when (val outcomeSign = pgpService.sign(original, privateFilepath, "password", true, "SHA256")) {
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

        assertTrue(pgpService.encryptPgpFile(source.absolutePath, encrypted.absolutePath, keys.publicPath) is Outcome.Success)
        val outcome = pgpService.decryptPgpFile(encrypted.absolutePath, decrypted.absolutePath, keys.secretPath, "file-password")

        assertTrue(outcome is Outcome.Success, "decrypt failed: $outcome")
        assertEquals(source.readText(), decrypted.readText())
        directory.deleteRecursively()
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

        assertTrue(pgpService.encryptPgpFile(source.absolutePath, encrypted.absolutePath, keys.publicPath) is Outcome.Success)
        encrypted.writeText(tamperWithArmoredBody(encrypted.readText()))

        val outcome = pgpService.decryptPgpFile(encrypted.absolutePath, decrypted.absolutePath, keys.secretPath, "tamper-password")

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
}
