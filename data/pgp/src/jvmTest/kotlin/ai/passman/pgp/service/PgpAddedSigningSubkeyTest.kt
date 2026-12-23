package ai.passman.pgp.service

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.domain.pgp.model.PgpVerifiedText
import ai.passman.pgp.SigningKeyUnavailableException
import ai.passman.pgp.singleKeyRef
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpKeys
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider

class PgpAddedSigningSubkeyTest {
    private val directory = Files.createTempDirectory("pgp-added-subkey").toFile()
    private val fixtures = PgpMessageFixtures(directory)
    private val secret = File(directory, "secret.pgp")
    private val public = File(directory, "public.pgp")
    private val password = "sender-password"
    private val encryptionFlags = KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE

    @BeforeTest
    fun setUp() {
        val generator = fixtures.rsaRingWithUsage(
            password, primaryFlags = KeyFlags.CERTIFY_OTHER, subkeyFlags = encryptionFlags,
        )
        secret.writeBytes(generator.generateSecretKeyRing().encoded)
        public.writeBytes(generator.generatePublicKeyRing().encoded)
    }

    @AfterTest
    fun cleanup() {
        directory.deleteRecursively()
    }

    @Test
    fun addSubKey_makesTheNewSigningSubkeySelectable() {
        val ref = secret.path.singleKeyRef()
        assertFailsWith<SigningKeyUnavailableException>("The original ring must have no eligible signer") {
            PgpKeys.readSecretKey(ref)
        }

        val added = fixtures.client.addRsaSubkey(public, secret, password, KeyFlags.SIGN_DATA)
        val selected = PgpKeys.readSecretKey(ref)
        assertTrue(selected.publicKey.hasFingerprint(added.fingerprint), "Signing must select the added RSA subkey")
    }

    @Test
    fun addSubKey_bindsTheSigningSubkeyInBothFilesAndKeepsItsExpiration() {
        val lifetime = 86_400L
        val added = fixtures.client.addRsaSubkey(public, secret, password, KeyFlags.SIGN_DATA, lifetime)

        forEachBinding(added) { primary, subkey, binding, file ->
            val hashed = binding.hashedSubPackets
            assertEquals(KeyFlags.SIGN_DATA, hashed.keyFlags, "$file must retain the signing flag")
            assertEquals(lifetime, hashed.keyExpirationTime, "$file must retain the requested key lifetime")
            assertTrue(fixtures.verifiesBinding(binding, primary, subkey), "$file must have a binding signed by the primary")
            val embedded = hashed.embeddedSignatures
            assertEquals(1, embedded.size(), "$file must have exactly one embedded signature in the hashed subpackets")
            val back = embedded.single()
            assertEquals(PGPSignature.PRIMARYKEY_BINDING, back.signatureType, "$file must embed a primary-key binding")
            back.init(JcaPGPContentVerifierBuilderProvider().setProvider(PgpHelper.BOUNCY_PROVIDER), subkey)
            assertTrue(back.verifyCertification(primary, subkey), "$file must have a primary-key binding signed by the new subkey")
        }
    }

    @Test
    fun addSubKey_clearSignatureVerifiesAsTheNewSigningSubkey() {
        val added = fixtures.client.addRsaSubkey(public, secret, password, KeyFlags.SIGN_DATA)
        val signed = fixtures.client.clearSign("Announcement", secret.path.singleKeyRef(), password)
        val clear = assertIs<Outcome.Success<String>>(signed, "The edited secret file must support clear-signing").value
        val ref = public.path.singleKeyRef()
        val result = fixtures.client.verifyClearSignature(clear, ref)
        val verified = assertIs<Outcome.Success<PgpVerifiedText>>(result, "The edited public file must verify the signature").value
        assertEquals(ref.primaryFingerprint, verified.signature.primaryFingerprint, "Verification must identify the primary")
        assertEquals(added.keyID, verified.signature.signingKeyId, "Verification must identify the added signing subkey")
    }

    @Test
    fun addSubKey_doesNotEmbedASignatureForAnEncryptionSubkey() {
        val added = fixtures.client.addRsaSubkey(public, secret, password, encryptionFlags)

        forEachBinding(added) { _, _, binding, file ->
            assertEquals(encryptionFlags, binding.hashedSubPackets.keyFlags, "$file must retain the encryption flags")
            assertTrue(binding.hashedSubPackets.embeddedSignatures.isEmpty, "$file must have no hashed embedded signature")
            assertTrue(binding.unhashedSubPackets.embeddedSignatures.isEmpty, "$file must have no unhashed embedded signature")
        }
    }

    private fun forEachBinding(added: PGPPublicKey, check: (PGPPublicKey, PGPPublicKey, PGPSignature, String) -> Unit) {
        val rings = listOf(
            secret.name to PgpKeys.loadSecretKeyRing(secret.path),
            public.name to PgpKeys.loadPublicKeyRing(public.path),
        )
        for ((file, ring) in rings) {
            val subkey = assertNotNull(ring.getPublicKey(added.fingerprint), "$file must contain the added subkey")
            val binding = subkey.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().singleOrNull()
            check(ring.publicKey, subkey, assertNotNull(binding, "$file must have one binding for the added subkey"), file)
        }
    }
}

internal fun PgpClient.addRsaSubkey(
    public: File,
    secret: File,
    password: String,
    flags: Int,
    lifetime: Long = 0,
): PGPPublicKey {
    val before = PgpKeys.loadPublicKeyRing(public.path)
    val primary = before.publicKey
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
        isSigningKey = false,
        isEncryptionKey = false,
    )
    val pair = PgpKeyPair(key, key.copy(fileName = secret.name, path = secret.path, type = PgpKeyType.Secret))
    addSubKey(pair, password, "RSA", 3072, flags, lifetime)

    val after = PgpKeys.loadPublicKeyRing(public.path)
    return assertNotNull(
        after.publicKeys.asSequence().singleOrNull { !it.isMasterKey && before.getPublicKey(it.fingerprint) == null },
        "The edited public file must contain exactly one new subkey",
    )
}
