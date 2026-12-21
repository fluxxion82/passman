package ai.passman.pgp.service

import ai.passman.logging.KLogger
import ai.passman.logging.Logger
import ai.passman.pgp.BaseTest
import ai.passman.pgp.TestContextFacade
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpKeys
import ai.passman.pgp.utils.RSAKeyPairGenerator
import ai.passman.domain.base.CoroutinesContextFacade
import java.io.*
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Security
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPPublicKey
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class PgpTest : BaseTest() {
    private lateinit var coroutinesContextFacade: CoroutinesContextFacade

    @get:Rule
    val temporaryFolder = TemporaryFolder()

    @Before
    fun setUp() {
        coroutinesContextFacade = TestContextFacade()
    }

    @Test
    fun testEncrypt() = runTest {
        val plainText = temporaryFolder.newFile("plaintext.txt").apply {
            writeText("hello text encrypt.\n")
        }
        val cryptedText = ByteArrayOutputStream()

        val pubKeyIn = File("src/jvmTest/resources/pgpTestPublicKey.asc")

        val pubKey = PgpKeys.readPublicKey(pubKeyIn.absolutePath)
        pubKey.let { PgpHelper.encryptFile(cryptedText, plainText, it, armor = true, withIntegrityCheck = true) }
        val encrypted = cryptedText.toString()

        assertTrue {
            encrypted.startsWith("-----BEGIN PGP MESSAGE-----")
        }
    }

    @Test
    fun decrypt() {
        val plainText = ByteArrayOutputStream()
        val cryptedText = ByteArrayInputStream(encryptedMessageConst.toByteArray())

        PgpHelper.decryptFile(
            cryptedText,
            plainText,
            PgpKeys.loadSecretKeyRing("src/jvmTest/resources/pgpTestPrivateKey.asc"),
            "password"
        )

        assertTrue {
            plainText.toString().startsWith("hello text encrypt.")
        }
    }

    @Test
    fun testSignEncryptAndVerifyDecrypt() {
        val plainText = temporaryFolder.newFile("plaintext.txt").apply {
            writeText("hello text to sign and encrypt.\n")
        }

        val pubKeyIn = File("src/jvmTest/resources/pgpTestPublicKey.asc")
        val priKeyIn = File("src/jvmTest/resources/pgpTestPrivateKey.asc")
        val signer = PgpMessageFixtures(temporaryFolder.root).rsaRing("Sender")

        val privateKey = PgpKeys.readSecretKey(signer.secretPath)
        val publicKey = PgpKeys.readPublicKey(pubKeyIn.absolutePath)

        val signed = PgpHelper.signAndEncrypt(plainText.readBytes(), privateKey, signer.password, publicKey, true)

        val secretRing = PgpKeys.loadSecretKeyRing(priKeyIn.absolutePath)
        val orig = PgpHelper.decryptAndVerify(signed, secretRing, "password") { keyId ->
            listOfNotNull(PgpKeys.findSignerById(signer.publicPath, keyId))
        }

        assertContentEquals(plainText.readBytes(), orig.bytes)
    }

    @Test
    fun testClearSignAndVerify() {
        val plainText = temporaryFolder.newFile("plaintext.txt").apply {
            writeText("hello text to clear sign.\n")
        }

        val signer = PgpMessageFixtures(temporaryFolder.root).rsaRing("Sender")

        val privateKey = PgpKeys.readSecretKey(signer.secretPath)

        val signed = PgpHelper.clearSign(plainText.readBytes(), privateKey, signer.password.toCharArray(), "SHA512")

        val verified = PgpHelper.verifyClearSign(signed, PgpKeys.readCertificates(File(signer.publicPath)))
        assertEquals(signer.verified, verified.signature)
    }

    @Test
    fun `clear signature verification never logs the text or its line bytes`() {
        val signer = PgpMessageFixtures(temporaryFolder.root).sender
        val text = "probe\nQ\nZ\nX\nV\n"
        val signed = PgpHelper.clearSign(text.toByteArray(), signer.signingKey, signer.password.toCharArray(), "SHA512")
        // Every argument a logger receives, including throwables and their causes.
        val captured = mutableListOf<String>()
        val capture = object : Logger {
            override fun log(
                priority: Logger.Priority,
                explicitTag: String?,
                inferredTag: String,
                message: String?,
                throwable: Throwable?,
                properties: Map<String, String>?,
            ) {
                captured += listOfNotNull(explicitTag, inferredTag, message)
                generateSequence(throwable) { it.cause }.take(8).forEach { captured += it.stackTraceToString() }
                properties?.forEach { (key, value) -> captured += key; captured += value }
            }
        }
        KLogger.registerLoggers(capture)
        try {
            val verified = PgpHelper.verifyClearSign(signed, PgpKeys.readCertificates(File(signer.publicPath)))
            assertEquals(signer.verified, verified.signature)
        } finally {
            KLogger.unregisterLoggers(capture)
        }

        // A one-character line can be recovered from the preceding line's decimal lookahead.
        val logged = captured.joinToString("\n")
        assertTrue("probe" !in logged)
        val recovered = Regex("""\b[0-9]{2,3}\b""").findAll(logged)
            .map { it.value.toInt().toChar() }
            .filter { it in "QZXV" }
            .joinToString("")
        // Any two consecutive lookahead bytes, not only all four. A lone number may be a line number in a tag.
        for (pair in listOf("QZ", "ZX", "XV")) {
            assertTrue(pair !in recovered, "the signed lines can be reconstructed from logged byte values")
        }
    }

    @Test
    fun testSignAndVerify() {
        val plainText = temporaryFolder.newFile("plaintext.txt").apply {
            writeText("hello text to sign.\n")
        }

        val pubKeyIn = File("src/jvmTest/resources/public.asc")
        val priKeyIn = File("src/jvmTest/resources/private.asc")

        val privateKey = PgpKeys.readSecretKey(priKeyIn.absolutePath)

        // val signed = pgpHelper.createDetachedSignature(privKey, "password".toCharArray(), plainText.readBytes())
        val signed = PgpHelper.sign(plainText.readBytes(), privateKey, "password", true)

        val verified = PgpHelper.verifySignature(signed, pubKeyIn.absolutePath)
        assertTrue(verified)
    }

    @Test
    fun testGenerateKeys() {
        val rkpg = RSAKeyPairGenerator()

        Security.addProvider(BouncyCastleProvider())

        val kpg: KeyPairGenerator = KeyPairGenerator.getInstance("RSA", "BC")
        kpg.initialize(1024)

        val kp: KeyPair = kpg.generateKeyPair()
        val secret = temporaryFolder.newFile("gen_private.asc")
        val public = temporaryFolder.newFile("gen_public.asc")
        secret.outputStream().use { secretOut ->
            public.outputStream().use { publicOut ->
                rkpg.exportKeyPair(secretOut, publicOut, kp.public, kp.private, "Test", "password".toCharArray(), true)
            }
        }
        val exported = PgpKeys.getSecretKeyRing(secret.readBytes(), "password")
        assertTrue(PgpKeys.loadPublicKeyRing(public.path).publicKey.hasFingerprint(exported.publicKey.fingerprint))
    }

    fun exportAscii(pgpKey: PGPPublicKey): String {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { os -> pgpKey.encode(os) }
        return out.toString()
    }

    fun ByteArray.toHex(): String = joinToString(separator = "") { eachByte -> "%02x".format(eachByte) }

    companion object {
        val encryptedMessageConst = """
            |-----BEGIN PGP MESSAGE-----
            |Version: BCPG v1.75.0

            |wcFMA5IvMxbRUUmQAQ/+OeSTg1e0kM86PDI94Ko4cw8UDolsLieOk7fuKSg4LYqG
            |t2fOLXetwlmLL4b705iEWZlsvo9bbnxiYNysb0hLbagPfgWplGMkb6d+Wd8OyhU1
            |D+kZ44jMpVcxK7rAFaklPSfZ6SpN9ZF1eZrmbc4ByG4AD14M3vzrB1DvFolWYRMs
            |EEc6bTOgvMwKSWnFSEI1MzWw3Y320PI/2G/fQ57cJcJlJ3AuOQgpvJ+4pgPl9oN8
            |BUOreFlX+tN62LmeCtdKihFr2Qutte059cKIVtS5veS6LXJE0jOPJKZI4yLEGdmR
            |R60UZbhyjWB3PW22eLQS9/SVu8/Gpaonzd7/52VqSHR08WQwUdH+8fLMRyy0dTKI
            |rk1igsReD+FNVQlKyOUyI7cMiABbDgaor564yCc1bXXzM/qQNhw4yxWaAbzn65OT
            |oIcohe59nGScDgb7pDnwVdHESSdAvmbDUw919zi/gDjbWLcKsdWcBSoltf9DFg+W
            |vZ8u78tcFoSLd0CgOO5kQ5m3DK5aADYxwiLt+AMfyonhN+Ez9ctIXNmqfmMfO+WK
            |dri4yUIZm0ngsgZlvu4IEo338W8H5yjuRdqTbBriK5Wes4+0SCWbVY137F2qpCS2
            |MfpkXRatYzJXhzHQjPgtgdkli8oWjkd/P7R4L7I9ITOda8EtJDBevZN6WtLpMnvS
            |TAENgHivRwUK1zwvekVYEwAF9ecsOjn9C8FNd8Wf0s7C1qcfvN97+sI0z4oibVCv
            |MnvoCKUgGCvnhP0bSNULIiTPQLbC1nviNIsBkhU=
            |=QRjc
            |-----END PGP MESSAGE-----
        """.trimMargin()

        val myEncryptedMessageConst = """
            |-----BEGIN PGP MESSAGE-----
            |Version: BCPG v1.75.0

            |wcFMAzrYVycfPgl2ARAAhQIP3bH/VStMQMS+ATOGzWiCAj4wvOvuCowMbr9efovu
            |xpEhlPRbq7hlXc/Nhl/XIRL+jTVYARPDsZI6koysguFdCL8jtBI8GRdklLsHENvU
            |SWgCQwLHwIeU8m7aj+eypYicwYV0XE5x3AMvk4CJ71EC5H+bV+iDsApvT6S4bX7t
            |h+vkAg0qIG8oumfhxOiEtOqMegCOIIGtDuaJhoX4YWVtXsV+80YCi6IiLXhRFyNH
            |o47l30TXRHRshiPnNu6WISiAmM+Xn9bXR/kXzzNPEyMCoh4ao0q3BmMPYc74VYrm
            |A7lF/W0FimKY8sNXQ5JduOZzjguyV7xtL8HLuk5TqoX+a7EwGi9zpAIE7rH1Mkt/
            |h/E1S1BhspyeFd0Szqb18ZtaiMy/qGEfubgg7tX0BfU2hgQD3tEo0fJbey/pgnKU
            |KF+FeWNkLzZdu0glcyYr0wWyquO/sLDqDfVB6P2+VN22ZjyppO7hm6GPKz1f7MCq
            |mVpxAuIoOnjEYMoGGn+Fm/UaYNNfUTPLWTBiE50lspQRpDC2Wv7pT37WmSjcdZa4
            |YoICQMHdPkZjuaXr/HyWIaCgF59qjAdgOG4o0Uu7u4a1yEL3QfPNv0XDSjrxVqAo
            |0L+jJjZ+0PrtNnxYbS3ZsfFHcIVSheI75XhG92+x5HTQihIGNK1BIXlm601ydPzS
            |TAHqTx4URtJ/TIRznEAYb5rozsJ9Dbml+ypJXyKUP/mMbM75D06VSDO+ydhO+uVz
            |ruDo75mjl+6BMEIgAzWLLfWkLqyVxvsFN+DTwyo=
            |=JdH9
            |-----END PGP MESSAGE-----
        """.trimMargin()
    }
}
