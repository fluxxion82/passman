package ai.passman.pgp.interop

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.pgp.service.PgpClient
import ai.passman.pgp.service.addRsaSubkey
import java.io.File
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import org.bouncycastle.bcpg.sig.KeyFlags

/** Run explicitly with ./gradlew -PpgpInterop=true :data:pgp:gpgInteropTest. */
class GpgInteropTest {
    @Test
    fun rsa() = exchange("rsa2048", "rsa2048")

    @Test
    fun ed25519AndCurve25519() = exchange("ed25519", "cv25519")

    @Test
    fun addSubKey_gpgVerifiesNewRsaSignerOnRsaPrimary() = verifyAddedSigner("rsa3072", "rsa3072")

    @Test
    fun addSubKey_gpgVerifiesNewRsaSignerOnEd25519Primary() = verifyAddedSigner("ed25519", "cv25519")

    private fun verifyAddedSigner(primary: String, encryption: String) = withHomes { _, alice, bob ->
        val client = PgpClient()
        val sender = alice.generate("Alice", primary, encryption, withSigningSubkey = false)
        val recipient = bob.generate("Bob", primary, encryption, withSigningSubkey = false)
        val added = client.addRsaSubkey(sender.public, sender.secret, "", KeyFlags.SIGN_DATA)
        val fingerprint = added.fingerprint.toHexString().uppercase()
        bob.run("--import", sender.public.path)

        val fromAlice = PgpKeyRef(sender.secret.path, sender.primary)
        val toBob = PgpKeyRef(recipient.public.path, recipient.primary)
        val clear = client.clearSign("Announcement", fromAlice, "").success("The added RSA subkey must clear-sign")
        bob.run("--verify", input = clear.encodeToByteArray()).assertSigner(sender, fingerprint)

        val message = client.signAndEncrypt("Message", toBob, fromAlice, "")
            .success("The added RSA subkey must sign the message encrypted for Bob")
        val decrypted = bob.run("--decrypt", input = message.encodeToByteArray())
        decrypted.assertRecipient(recipient)
        decrypted.assertSigner(sender, fingerprint)
    }

    private fun exchange(signingAlgorithm: String, encryptionAlgorithm: String) = withHomes { dir, alice, bob ->
        val sender = alice.generate("Alice", signingAlgorithm, encryptionAlgorithm)
        val recipient = bob.generate("Bob", signingAlgorithm, encryptionAlgorithm)
        alice.run("--import", recipient.public.path)
        bob.run("--import", sender.public.path)
        roundTrips(dir, alice, bob, sender, recipient)
    }

    private fun withHomes(block: (File, Gpg, Gpg) -> Unit) {
        val dir = Files.createTempDirectory("pgp-").toFile()
        try {
            Gpg(File(dir, "a")).use { alice ->
                Gpg(File(dir, "b")).use { bob ->
                    block(dir, alice, bob)
                }
            }
        } finally {
            check(dir.deleteRecursively()) { "Failed to remove temporary GPG files" }
        }
    }

    private fun roundTrips(dir: File, alice: Gpg, bob: Gpg, sender: Keys, recipient: Keys) {
        val client = PgpClient()
        val text = "ü\r\n二\nend"
        val pub = File(dir, "public.pgp")
        val sec = File(dir, "secret.pgp")
        // Put a valid but undesired certificate first for each operation. GPG's own
        // homes remain isolated and contain only their respective secret key.
        pub.writeBytes(sender.public.readBytes() + recipient.public.readBytes())
        sec.writeBytes(recipient.secret.readBytes() + sender.secret.readBytes())
        val toBob = PgpKeyRef(pub.path, recipient.primary)
        val fromAlice = PgpKeyRef(sec.path, sender.primary)
        val bobSecret = PgpKeyRef(sec.path, recipient.primary)

        val message = client.signAndEncrypt(text, toBob, fromAlice, "").success()
        val decrypted = bob.run("--decrypt", input = message.encodeToByteArray())
        decrypted.assertRecipient(recipient)
        decrypted.assertSigner(sender)
        assertTrue(text.encodeToByteArray().contentEquals(decrypted.bytes), "Passman changed the text")
        alice.run("--decrypt", input = message.encodeToByteArray(), expectFailure = true).status("NO_SECKEY")

        val incoming = alice.encrypt(text.encodeToByteArray(), recipient, sender)
        val verified = client.verifyAndDecrypt(incoming.decodeToString(), bobSecret, "", listOf(pub.path)).success()
        assertTrue(verified.output == text, "Text from GPG changed")
        sender.assertVerified(verified.signature)

        val source = File(dir, "source")
        val encrypted = File(dir, "message.asc")
        val output = File(dir, "output")
        for (bytes in listOf(byteArrayOf(0, -1, 65), byteArrayOf(), "end\r\n".encodeToByteArray())) {
            source.writeBytes(bytes)
            client.signAndEncryptFile(source.path, encrypted.path, toBob, fromAlice, "").success()
            val result = bob.run("--decrypt", encrypted.path)
            result.assertRecipient(recipient)
            result.assertSigner(sender)
            assertTrue(bytes.contentEquals(result.bytes), "Passman changed file bytes")
            assertTrue(bytes.contentEquals(source.readBytes()), "Signing changed the source file")

            encrypted.writeBytes(alice.encrypt(bytes, recipient, sender))
            val received = client.verifyAndDecryptFile(encrypted.path, output, bobSecret, "", listOf(pub.path)).success()
            sender.assertVerified(received.signature)
            assertTrue(bytes.contentEquals(output.readBytes()), "File from GPG changed")
        }

        val announcement = "Public announcement"
        val clear = client.clearSign(announcement, fromAlice, "").success()
        bob.run("--verify", input = clear.encodeToByteArray()).assertSigner(sender)
        val signed = alice.run("--clear-sign", input = announcement.encodeToByteArray()).bytes.decodeToString()
        val chosen = PgpKeyRef(sender.public.path, sender.primary)
        assertEquals(announcement, client.verifyClearSignature(signed, chosen).success().text)
        assertIs<Outcome.Error>(client.verifyClearSignature(signed.replace(announcement, "Changed"), chosen))
    }

    private fun <T : Any> Outcome<T>.success(message: String? = null): T = assertIs<Outcome.Success<T>>(this, message).value

    private class Keys(
        val primary: String,
        val signing: String?,
        val encryption: String,
        val public: File,
        val secret: File,
    ) {
        fun assertVerified(status: PgpSignatureStatus) {
            val verified = assertIs<PgpSignatureStatus.Verified>(status)
            assertEquals(primary, verified.primaryFingerprint)
            assertEquals(requireNotNull(signing).takeLast(16).toULong(16).toLong(), verified.signingKeyId)
        }
    }

    private class Result(val bytes: ByteArray, private val statuses: List<String>) {
        fun status(name: String): List<String> =
            statuses.single { it.startsWith("[GNUPG:] $name ") }.split(' ').drop(2)

        fun assertSigner(sender: Keys, signing: String = requireNotNull(sender.signing)) {
            val signature = status("VALIDSIG")
            assertEquals(signing, signature.first(), "VALIDSIG must identify the exact signing subkey")
            assertEquals(sender.primary, signature.last(), "VALIDSIG must identify the sender's primary")
        }

        fun assertRecipient(recipient: Keys) {
            assertEquals(recipient.encryption.takeLast(16), status("ENC_TO").first())
            assertEquals(listOf(recipient.encryption, recipient.primary), status("DECRYPTION_KEY").take(2))
        }
    }

    private class Gpg(private val home: File) : AutoCloseable {
        init {
            Files.createDirectory(home.toPath())
        }

        fun generate(name: String, sign: String, encrypt: String, withSigningSubkey: Boolean = true): Keys {
            val uid = "$name <$name@example.test>"
            val primary = run("--quick-generate-key", uid, sign, "cert", "0").status("KEY_CREATED")[1]
            val signing = if (withSigningSubkey) {
                run("--quick-add-key", primary, sign, "sign", "0").status("KEY_CREATED")[1]
            } else null
            val encryption = run("--quick-add-key", primary, encrypt, "encr", "0").status("KEY_CREATED")[1]
            val public = File(home, "public.pgp").apply { writeBytes(run("--export", primary).bytes) }
            val secret = File(home, "secret.pgp").apply { writeBytes(run("--export-secret-keys", primary).bytes) }
            return Keys(primary, signing, encryption, public, secret)
        }

        fun encrypt(bytes: ByteArray, recipient: Keys, sender: Keys) = run(
            "--armor", "--trust-model", "always", "--recipient", recipient.encryption + "!",
            "--local-user", requireNotNull(sender.signing) + "!", "--sign", "--encrypt", input = bytes,
        ).bytes

        // File redirection prevents pipe deadlocks. Never print argv, diagnostics or document bytes.
        fun run(vararg args: String, input: ByteArray = byteArrayOf(), expectFailure: Boolean = false): Result {
            val stdin = File(home, "input").apply { writeBytes(input) }
            val stdout = File(home, "output")
            val stderr = File(home, "status")
            val builder = ProcessBuilder(
                "gpg", "--no-options", "--batch", "--yes", "--no-tty", "--status-fd", "2",
                "--pinentry-mode", "loopback", "--passphrase", "", *args,
            ).redirectInput(stdin).redirectOutput(stdout).redirectError(stderr)
            val exit = execute(builder)
            check((exit != 0) == expectFailure) { "Unexpected GPG exit $exit for ${args.first()}" }
            return Result(stdout.readBytes(), stderr.readLines().filter { it.startsWith("[GNUPG:] ") })
        }

        private fun execute(builder: ProcessBuilder): Int {
            builder.environment()["GNUPGHOME"] = home.absolutePath
            val process = builder.start()
            try {
                check(process.waitFor(60, TimeUnit.SECONDS)) { "GPG timed out" }
                return process.exitValue()
            } finally {
                if (process.isAlive) process.destroyForcibly().waitFor()
            }
        }

        override fun close() {
            check(execute(ProcessBuilder("gpgconf", "--kill", "gpg-agent")) == 0) {
                "Failed to stop disposable GPG agent"
            }
        }
    }
}
