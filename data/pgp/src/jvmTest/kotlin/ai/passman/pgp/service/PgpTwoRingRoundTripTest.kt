package ai.passman.pgp.service

import ai.passman.pgp.singleKeyRef
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.pgp.utils.PgpKeys
import ai.passman.pgp.utils.UNKNOWN_ALGORITHM_ID
import ai.passman.pgp.utils.unknownAlgorithmSubkeyPacket
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs

class PgpTwoRingRoundTripTest {
    private lateinit var directory: File
    private lateinit var fixtures: PgpMessageFixtures

    @BeforeTest
    fun setUp() {
        directory = Files.createTempDirectory("pgp-two-ring-round-trip").toFile()
        fixtures = PgpMessageFixtures(directory)
    }

    @AfterTest
    fun tearDown() {
        directory.deleteRecursively()
    }

    @Test
    fun `text decrypts with the recipient and verifies as the sender signing subkey`() {
        val recipient = fixtures.rsaRing("Recipient")
        val sender = fixtures.rsaRing("Sender")
        for (text in listOf(TEXT, "$TEXT\n", "", "ü\r\n二\nend")) {
            val message = assertIs<Outcome.Success<String>>(
                fixtures.client.signAndEncrypt(text, recipient.publicPath.singleKeyRef(), sender.secretPath.singleKeyRef(), sender.password),
            ).value
            val decrypted = assertIs<Outcome.Success<PgpDecryption>>(
                fixtures.client.verifyAndDecrypt(message, recipient.secretPath.singleKeyRef(), recipient.password, listOf(sender.publicPath)),
            ).value

            assertEquals(text, decrypted.output)
            assertVerifiedSender(sender, decrypted)
        }
    }

    @Test
    fun `the signing ring cannot decrypt the signed message`() {
        val recipient = fixtures.rsaRing("Recipient")
        val sender = fixtures.rsaRing("Sender")
        val message = signedText(recipient, sender)

        val outcome =
            fixtures.client.verifyAndDecrypt(message, sender.secretPath.singleKeyRef(), sender.password, listOf(sender.publicPath))

        assertEquals(PgpFailure.NotEncryptedToKey, assertIs<Outcome.Error>(outcome).cause)
    }

    @Test
    fun `a file decrypts with the recipient and verifies as the sender signing subkey`() {
        val recipient = fixtures.rsaRing("Recipient")
        val sender = fixtures.rsaRing("Sender")
        val input = File(directory, "input.bin")
        val encrypted = File(directory, "encrypted.asc")
        val output = File(directory, "output.bin")
        for (bytes in listOf(
            byteArrayOf(0, 0xff.toByte(), 0x41),
            byteArrayOf(),
            TEXT.encodeToByteArray(),
            "$TEXT\n".encodeToByteArray(),
            "$TEXT\r\n".encodeToByteArray(),
            "ü\r\n二\nend".encodeToByteArray(),
        )) {
            input.writeBytes(bytes)
            val encryptedPath = assertIs<Outcome.Success<String>>(
                fixtures.client.signAndEncryptFile(
                    input.absolutePath, encrypted.absolutePath, recipient.publicPath.singleKeyRef(), sender.secretPath.singleKeyRef(), sender.password,
                ),
            ).value
            val decrypted = assertIs<Outcome.Success<PgpDecryption>>(
                fixtures.client.verifyAndDecryptFile(
                    encryptedPath, output, recipient.secretPath.singleKeyRef(), recipient.password, listOf(sender.publicPath),
                ),
            ).value

            assertContentEquals(bytes, input.readBytes())
            assertContentEquals(bytes, File(decrypted.output).readBytes())
            assertVerifiedSender(sender, decrypted)
        }
    }

    @Test
    fun `signing and encrypting reports the unsupported recipient algorithm`() {
        val recipient = fixtures.rsaRing("Recipient")
        val sender = fixtures.rsaRing("Sender")
        val unsupported = File(directory, "unsupported-recipient.pgp").apply {
            writeBytes(recipient.certificate.encoded + unknownAlgorithmSubkeyPacket())
        }

        val outcome =
            fixtures.client.signAndEncrypt(TEXT, recipient.publicPath.singleKeyRef().copy(path = unsupported.absolutePath), sender.secretPath.singleKeyRef(), sender.password)

        val error = assertIs<Outcome.Error>(outcome)
        assertEquals(
            "this key uses algorithm $UNKNOWN_ALGORITHM_ID, which this version cannot read; refusing to encrypt to it",
            error.message,
        )
        assertEquals(UNKNOWN_ALGORITHM_ID, assertIs<PgpFailure.UnsupportedKeyAlgorithm>(error.cause).algorithmId)
    }

    @Test
    fun `signing reports the unsupported algorithm on a secret ring`() {
        val sender = fixtures.sender
        val signer = sender.secretPath.singleKeyRef()
        val secret = PgpKeys.loadSecretKeyRing(sender.secretPath)
        File(sender.secretPath).writeBytes(secret.encoded + unknownAlgorithmSubkeyPacket())

        val outcome = fixtures.client.clearSign(TEXT, signer, sender.password)
        val error = assertIs<Outcome.Error>(outcome)
        assertEquals(UNKNOWN_ALGORITHM_ID, assertIs<PgpFailure.UnsupportedKeyAlgorithm>(error.cause).algorithmId)
    }

    private fun signedText(recipient: PgpMessageFixtures.Ring, sender: PgpMessageFixtures.Ring): String =
        assertIs<Outcome.Success<String>>(
            fixtures.client.signAndEncrypt(TEXT, recipient.publicPath.singleKeyRef(), sender.secretPath.singleKeyRef(), sender.password),
        ).value

    private fun assertVerifiedSender(sender: PgpMessageFixtures.Ring, decrypted: PgpDecryption) {
        val signature = assertIs<PgpSignatureStatus.Verified>(decrypted.signature)
        assertEquals(sender.signingId, signature.signingKeyId)
        assertEquals(sender.verified.primaryFingerprint, signature.primaryFingerprint)
    }

    private companion object {
        const val TEXT = "Message for the recipient"
    }
}
