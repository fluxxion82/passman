package ai.passman.pgp.service

import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.pgp.singleKeyRef
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpKeys
import org.bouncycastle.bcpg.sig.KeyFlags
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class PgpSelectedCertificateTest {
    private val dir = Files.createTempDirectory("pgp-selected").toFile()
    private val fixtures = PgpMessageFixtures(dir)
    private val client = fixtures.client

    @AfterTest
    fun cleanup() {
        dir.deleteRecursively()
    }

    @Test
    fun `selected primary controls the recipient across file orders`() {
        val a = fixtures.recipient
        val b = fixtures.sender
        val file = File(dir, "both.pgp")
        for (order in listOf(listOf(a, b), listOf(b, a))) {
            file.writeBytes(order.first().certificate.encoded + order.last().certificate.encoded)
            for (chosen in order) {
                val ciphertext = assertIs<Outcome.Success<String>>(
                    client.encryptPgpMessage("exact", PgpKeyRef(file.path, chosen.verified.primaryFingerprint)),
                ).value
                val result = client.decryptPgpMessage(ciphertext, chosen.secretPath.singleKeyRef(), chosen.password)
                assertEquals("exact", assertIs<Outcome.Success<PgpDecryption>>(result).value.output)
            }
        }
    }

    @Test
    fun `selected signer and decryption key can both be second in a file`() {
        val a = fixtures.recipient
        val b = fixtures.sender
        val file = File(dir, "both-secret.pgp")
        file.writeBytes(PgpKeys.loadSecretKeyRing(a.secretPath).encoded + PgpKeys.loadSecretKeyRing(b.secretPath).encoded)
        for ((recipient, signer) in listOf(a to b, b to a)) {
            val ciphertext = assertIs<Outcome.Success<String>>(
                client.signAndEncrypt(
                    "exact", recipient.publicPath.singleKeyRef(),
                    PgpKeyRef(file.path, signer.verified.primaryFingerprint), signer.password,
                ),
            ).value
            val selected = PgpKeyRef(file.path, recipient.verified.primaryFingerprint)
            val verified = client.verifyAndDecrypt(ciphertext, selected, recipient.password, listOf(file.path))
            assertIs<Outcome.Error>(client.decryptPgpMessage(ciphertext, signer.secretPath.singleKeyRef(), signer.password))
            assertEquals(signer.verified, assertIs<Outcome.Success<PgpDecryption>>(verified).value.signature)
        }
    }

    @Test
    fun `expired signer refused for new messages`() {
        val expired = fixtures.historicalSigner(lifetimeSeconds = 86_400)
        assertIs<Outcome.Error>(
            client.signAndEncrypt("exact", fixtures.recipient.publicPath.singleKeyRef(), expired.secretPath.singleKeyRef(), expired.password),
        )
    }

    @Test
    fun `a stale or ambiguous selection cannot overwrite the destination`() {
        val recipient = fixtures.recipient
        val chosen = recipient.publicPath.singleKeyRef()
        val source = File(dir, "message").apply { writeText("exact") }
        val destination = File(dir, "result").apply { writeText("keep") }
        val cert = recipient.certificate.encoded
        for (bytes in listOf(fixtures.other.certificate.encoded, cert + cert)) {
            File(chosen.path).writeBytes(bytes)
            assertIs<Outcome.Error>(client.encryptPgpFile(source.path, destination.path, chosen))
            assertEquals("keep", destination.readText())
        }
    }

    @Test
    fun `a revoked recipient is refused for new encryption`() {
        val revoked = fixtures.withRevocation(fixtures.recipient)
        assertIs<Outcome.Error>(client.encryptPgpMessage("exact", revoked.singleKeyRef()))
    }

    @Test
    fun `a signing subkey requires the binding accepted by verification`() {
        val ring = fixtures.rsaRingWithUsage(
            "pwd", KeyFlags.CERTIFY_OTHER, KeyFlags.SIGN_DATA, backSignature = false,
        ).generateSecretKeyRing()
        val secret = File(dir, "no-back-signature").apply { writeBytes(ring.encoded) }
        assertIs<Outcome.Error>(client.clearSign("exact", secret.path.singleKeyRef(), "pwd"))
    }

    @Test
    fun `expired primary cannot create messages but can still decrypt old content`() {
        val ring = fixtures.historicalSigner(lifetimeSeconds = 86_400, rsa = true)
        val recipient = ring.publicPath.singleKeyRef()
        val secret = ring.secretPath.singleKeyRef()
        val bytes = PgpHelper.signAndEncrypt(
            "old".encodeToByteArray(), fixtures.sender.signingKey, fixtures.sender.password, ring.certificate.publicKey, true,
        )
        val result = client.decryptPgpMessage(bytes.decodeToString(), secret, ring.password)
        assertEquals("old", assertIs<Outcome.Success<PgpDecryption>>(result).value.output)
        assertIs<Outcome.Error>(client.encryptPgpMessage("new", recipient))
        assertIs<Outcome.Error>(client.clearSign("new", secret, ring.password))
        assertIs<Outcome.Error>(client.sign("new", secret, ring.password, true, "SHA256"))
    }

    @Test
    fun `a revoked copy rules out a signing subkey even with its original secret ring`() {
        val sender = fixtures.rsaRing("Sender")
        val revoked = fixtures.withRevocation(sender)
        val copies = PgpKeys.readCertificates(File(revoked))
        val signer = sender.secretPath.singleKeyRef()
        assertIs<Outcome.Error>(client.clearSign("text", signer, sender.password, copies))
        assertIs<Outcome.Error>(
            client.signAndEncrypt("text", fixtures.recipient.publicPath.singleKeyRef(), signer, sender.password, copies),
        )
    }
}
