package ai.passman.pgp

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.domain.pgp.model.PgpVerifiedText
import ai.passman.pgp.service.PgpClient
import ai.passman.pgp.utils.PgpKeyRingSupport
import ai.passman.pgp.utils.PgpKeys
import ai.passman.pgp.utils.inspectKeyFileForDeletion
import ai.passman.pgp.utils.inspectKeyRingSupport
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class HistoricalKeyInputTest {
    private val client = PgpClient()
    private val password = "historical-passphrase"
    private val text = "Historical message"
    private lateinit var directory: File

    @BeforeTest
    fun setUp() {
        directory = Files.createTempDirectory("pgp-historical").toFile()
    }

    @AfterTest
    fun cleanup() {
        directory.deleteRecursively()
    }

    @Test
    fun dsaElGamal_existingKeysRemainUsable() {
        assertUsable("dsa-elgamal", "10F5EACD5A88CE96EE556E72D979C521CE8203F7")
    }

    @Test
    fun rsa2048_existingKeysRemainUsable() {
        assertUsable("rsa2048", "F38F91976A88F7182A552E8A8E14ED38ED57292D")
    }

    @Test
    fun rfc9980_v4MlKemSubkeyOpensBothMessageFormats() {
        val primary = "342e5db2de345215cb2c944f7102ffed3b9cf12d"
        val subkey = "e51dbfea51936988b5428fffa4f95f985ed61a51"

        fun fixture(name: String) = assertNotNull(javaClass.getResourceAsStream("/rfc9980/$name.asc"))
            .use { it.readBytes() }

        fun keyFile(kind: String): File {
            val bytes = fixture("v4-$kind")
            assertEquals(PgpKeyRingSupport.Supported, inspectKeyRingSupport(bytes))
            val inventory = inspectKeyFileForDeletion(bytes)
            assertTrue(inventory.complete)
            val owner = inventory.primaries.single()
            assertEquals(primary, owner.fingerprint)
            assertEquals(kind == "secret", owner.secret)
            return File(directory, "$kind.asc").apply { writeBytes(bytes) }
        }

        val public = PgpKeys.loadPublicKeyRing(keyFile("public").path)
        val secret = PgpKeyRef(keyFile("secret").path, primary.uppercase())
        val encryptionKey = public.publicKeys.asSequence().single { !it.isMasterKey }
        assertEquals(35, encryptionKey.algorithm)
        assertEquals(subkey, encryptionKey.fingerprint.toHexString())
        val privateKey = PgpKeys.loadSecretKeyRing(secret).secretKeys.asSequence().single { !it.isMasterKey }
        assertEquals(subkey, privateKey.fingerprint.toHexString())

        for (format in listOf("seipd-v1", "seipd-v2")) {
            val result = client.decryptPgpMessage(fixture(format).decodeToString(), secret, "")
            assertEquals("Testing\n", assertIs<Outcome.Success<PgpDecryption>>(result, format).value.output, format)
        }
    }

    private fun assertUsable(name: String, fingerprint: String) {
        fun fixture(kind: String): ByteArray {
            val path = "/historical/$name-$kind.asc"
            return assertNotNull(javaClass.getResourceAsStream(path), "The frozen GnuPG input $path must exist")
                .use { it.readBytes() }
        }

        fun keyFile(kind: String): File {
            val bytes = fixture(kind)
            assertEquals(PgpKeyRingSupport.Supported, inspectKeyRingSupport(bytes), "$name $kind must remain supported")
            return File(directory, "$name-$kind.asc").apply { writeBytes(bytes) }
        }

        val public = keyFile("public")
        val secret = keyFile("secret")
        val publicRef = PgpKeyRef(public.path, fingerprint)
        val secretRef = PgpKeyRef(secret.path, fingerprint)
        val encrypted = fixture("message").decodeToString()
        val clear = fixture("clear").decodeToString()

        fun decrypt(message: String, passphrase: String) =
            client.verifyAndDecrypt(message, secretRef, passphrase, listOf(public.path))

        fun assertVerified(message: String, passphrase: String, expected: String) {
            val result = assertIs<Outcome.Success<PgpDecryption>>(
                decrypt(message, passphrase), "$name must decrypt and verify the signed message",
            ).value
            assertEquals(expected, result.output, "$name must recover the original plaintext")
            val verified = assertIs<PgpSignatureStatus.Verified>(result.signature, "$name must verify the signer")
            assertEquals(fingerprint, verified.primaryFingerprint, "$name must identify the signing certificate")
        }

        fun assertWrongPassword(passphrase: String) {
            val error = assertIs<Outcome.Error>(decrypt(encrypted, passphrase), "$name must reject a wrong passphrase")
            assertEquals(PgpFailure.WrongPassword, error.cause, "$name must fail while unlocking the key")
        }

        assertVerified(encrypted, password, text)
        assertWrongPassword("wrong-passphrase")

        val verified = assertIs<Outcome.Success<PgpVerifiedText>>(
            client.verifyClearSignature(clear, publicRef), "$name must verify the GnuPG clear signature",
        ).value
        assertEquals(text, verified.text, "$name must return the signed text without the armor separator")
        assertEquals(fingerprint, verified.signature.primaryFingerprint, "$name must identify the clear signer")

        val altered = clear.replaceFirst(text, "Historical messagE")
        val error = assertIs<Outcome.Error>(
            client.verifyClearSignature(altered, publicRef), "$name must reject a one-character edit to signed text",
        )
        assertEquals(PgpFailure.SignatureMismatch, error.cause, "$name must detect the signature mismatch")

        val newPassword = "changed-passphrase"
        client.changePassword(testKeyPair(public, secret), password, newPassword)
        assertVerified(encrypted, newPassword, text)
        assertWrongPassword(password)

        val original = "New message for $name"
        val signed = assertIs<Outcome.Success<String>>(
            client.signAndEncrypt(original, publicRef, secretRef, newPassword),
            "$name must still sign and encrypt new messages after the password change",
        ).value
        assertVerified(signed, newPassword, original)
    }
}
