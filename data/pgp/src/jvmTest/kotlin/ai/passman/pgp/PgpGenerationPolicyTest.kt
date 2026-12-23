package ai.passman.pgp

import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.keys.model.DSA
import ai.passman.keys.model.ELGAMAL
import ai.passman.keys.model.PGPKeyAlgo
import ai.passman.keys.model.RSA
import ai.passman.pgp.service.PgpMessageFixtures
import ai.passman.pgp.utils.PgpKeys
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags

class PgpGenerationPolicyTest {
    private lateinit var directory: File

    // Check ordinary sizes first. Without a policy check, the provider stalls on 3071 bits.
    private val undersizedRsa = listOf(2048, 1024, 3071)

    @BeforeTest
    fun setUp() {
        directory = Files.createTempDirectory("pgp-generation").toFile()
    }

    @AfterTest
    fun cleanup() {
        directory.deleteRecursively()
    }

    @Test
    fun createPgpKeyRingGenerator_rejectsDsa() = assertRingRefused(DSA, 3072)

    @Test
    fun createPgpKeyRingGenerator_rejectsElGamal() = assertRingRefused(ELGAMAL, 3072)

    @Test
    fun createPgpKeyRingGenerator_rejectsRsaBelow3072() {
        for (length in undersizedRsa) assertRingRefused(RSA, length)
    }

    @Test
    fun createKeyPair_rejectsDsa() = assertPairRefused(DSA, 3072)

    @Test
    fun createKeyPair_rejectsElGamal() = assertPairRefused(ELGAMAL, 3072)

    @Test
    fun createKeyPair_rejectsRsaBelow3072() {
        for (length in undersizedRsa) assertPairRefused(RSA, length)
    }

    @Test
    fun createKeyPair_acceptsRsa3072() {
        val key = PgpKeys.createKeyPair(3072, RSA).publicKey
        assertEquals(PublicKeyAlgorithmTags.RSA_GENERAL, key.algorithm, "The generated key must be RSA")
        assertEquals(3072, key.bitStrength, "RSA generation must accept exactly 3072 bits")
    }

    @Test
    fun addSubKey_rejectsDsaWithoutWriting() = assertSubKeyRefused("DSA", 3072, KeyFlags.SIGN_DATA)

    @Test
    fun addSubKey_rejectsElGamalWithoutWriting() = assertSubKeyRefused("ElGamal", 3072, KeyFlags.ENCRYPT_COMMS)

    @Test
    fun addSubKey_rejectsUnknownWithoutWriting() = assertSubKeyRefused("Unknown", 3072, KeyFlags.SIGN_DATA)

    @Test
    fun addSubKey_rejectsRsa2048WithoutWriting() = assertSubKeyRefused("RSA", 2048, KeyFlags.SIGN_DATA)

    private fun assertRingRefused(algorithm: PGPKeyAlgo, length: Int) {
        assertRefused(algorithm.toString(), length) {
            PgpKeys.createPgpKeyRingGenerator("Tester", algorithm, length, 0, "password", s2kCount = 0x60)
        }
    }

    private fun assertPairRefused(algorithm: PGPKeyAlgo, length: Int) {
        assertRefused(algorithm.toString(), length) { PgpKeys.createKeyPair(length, algorithm) }
    }

    private fun assertSubKeyRefused(algorithm: String, length: Int, flags: Int) {
        val fixtures = PgpMessageFixtures(directory)
        val ring = fixtures.sender
        val public = File(ring.publicPath)
        val secret = File(ring.secretPath)
        val pair = testKeyPair(public, secret)
        val publicBefore = public.readBytes()
        val secretBefore = secret.readBytes()

        assertRefused(algorithm, length) {
            fixtures.client.addSubKey(pair, ring.password, algorithm, length, flags, 0)
        }
        val refusal = "Refusing $algorithm/$length"
        assertContentEquals(publicBefore, public.readBytes(), "$refusal must preserve the public file")
        assertContentEquals(secretBefore, secret.readBytes(), "$refusal must preserve the secret file")
    }

    private fun assertRefused(algorithm: String, length: Int, generate: () -> Unit) {
        val failure = assertFailsWith<IllegalArgumentException>("Generation must refuse $algorithm/$length", generate)
        val message = failure.message.orEmpty()
        assertTrue(
            message.contains(algorithm, ignoreCase = true) ||
                (algorithm == "RSA" && (message.contains(length.toString()) || message.contains("3072"))),
            "The refusal must identify $algorithm or the rejected RSA size, got '$message'",
        )
    }
}

internal fun testKeyPair(public: File, secret: File): PgpKeyPair {
    val primary = PgpKeys.loadPublicKeyRing(public.path).publicKey
    val key = PgpKey(
        fileName = public.name,
        path = public.path,
        type = PgpKeyType.Public,
        keyId = primary.keyID,
        creationTime = primary.creationTime.time,
        expirationTime = null,
        isRevoked = false,
        algorithm = primary.algorithm.toString(),
        bitStrength = primary.bitStrength,
        userIds = emptyList(),
        fingerprint = primary.fingerprint.toHexString().uppercase(),
        isMaster = true,
        isSigningKey = true,
        isEncryptionKey = false,
    )
    return PgpKeyPair(key, key.copy(fileName = secret.name, path = secret.path, type = PgpKeyType.Secret))
}
