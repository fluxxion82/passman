package ai.passman.pgp.service

import ai.passman.crypto.io.DurableFiles
import ai.passman.crypto.io.DurableWriter
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.pgp.utils.PgpKeys
import ai.passman.pgp.utils.UNSAFE_KEY_EDIT
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPKeyRing
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory

/**
 * Adding, revoking and removing a subkey on one certificate of a key file that holds several.
 * Only the selected ring may change; every other ring keeps its exact packets and stays usable,
 * in the secret file and in the public file.
 */
class PgpSubkeyCollectionTest {
    private val dir = Files.createTempDirectory("pgp-subkey-collection").toFile()
    private val fixtures = PgpMessageFixtures(dir)

    @AfterTest
    fun cleanup() {
        dir.deleteRecursively()
    }

    /** One subkey operation, run against [ring] (whose subkey is [PgpMessageFixtures.Ring.signingId]). */
    private enum class Operation { ADD, REVOKE, REMOVE }

    /** Runs [check] for every operation and reports each one that failed, so one failure hides no other. */
    private fun forEachOperation(check: (Operation) -> Unit) {
        val failures = Operation.entries.mapNotNull { operation ->
            runCatching { check(operation) }.exceptionOrNull()?.let { "$operation: ${it.javaClass.simpleName}: ${it.message}" }
        }
        if (failures.isNotEmpty()) throw AssertionError(failures.joinToString(" | "))
    }

    private fun PgpClient.run(operation: Operation, pair: PgpKeyPair, ring: PgpMessageFixtures.Ring, subkeyId: Long = ring.signingId) {
        when (operation) {
            Operation.ADD -> addSubKey(pair, ring.password, "RSA", 2048, KeyFlags.ENCRYPT_COMMS, 0)
            Operation.REVOKE -> revokeSubkey(pair, ring.password, subkeyId.toString())
            Operation.REMOVE -> removeSubkey(pair, ring.password, subkeyId.toString())
        }
    }

    private fun assertBothEdited(operation: Operation, original: PgpMessageFixtures.Ring, secret: PGPKeyRing, public: PGPKeyRing) {
        assertTrue(secret is PGPSecretKeyRing && public is PGPPublicKeyRing)
        assertEdited(operation, original, secret, "the secret file")
        assertEdited(operation, original, public, "the public file")
        if (operation == Operation.ADD) {
            val addedSecret = secret.secretKeys.asSequence().single { original.certificate.getPublicKey(it.publicKey.fingerprint) == null }
            val addedPublic = public.publicKeys.asSequence().single { original.certificate.getPublicKey(it.fingerprint) == null }
            assertTrue(addedPublic.hasFingerprint(addedSecret.publicKey.fingerprint), "the files gained different subkeys")
        }
    }

    /** The edit [operation] was meant to make is present on [edited], which started as [original]. */
    private fun assertEdited(operation: Operation, original: PgpMessageFixtures.Ring, edited: PGPKeyRing, where: String) {
        assertTrue(edited.publicKey.hasFingerprint(original.certificate.publicKey.fingerprint), "$operation: $where is not the selected ring")
        val before = original.certificate.publicKeys.asSequence().count()
        val after = edited.publicKeys.asSequence().toList()
        when (operation) {
            Operation.ADD -> {
                assertEquals(before + 1, after.size, "$operation: $where did not gain a subkey")
                if (edited is PGPSecretKeyRing) for (key in edited.secretKeys) PgpKeys.getPrivateKey(key, original.password)
            }
            Operation.REVOKE -> assertRevoked(edited, original.signingId, where)
            Operation.REMOVE -> {
                assertNull(edited.getPublicKey(original.signingId), "$operation: $where still holds the subkey")
                assertEquals(before - 1, after.size, "$operation: $where lost more than the subkey")
            }
        }
    }

    private fun assertRevoked(ring: PGPKeyRing, id: Long, where: String) {
        val subkey = assertNotNull(ring.getPublicKey(id), "$where lost the revoked subkey")
        val revoked = subkey.getSignaturesOfType(PGPSignature.SUBKEY_REVOCATION).asSequence().any {
            fixtures.verifiesBinding(it, ring.publicKey, subkey)
        }
        assertTrue(revoked, "$where has no valid subkey revocation")
    }

    /** [ring]'s secret ring in the file has the original packets, and every key in it still unlocks. */
    private fun assertUsable(ring: PgpMessageFixtures.Ring, secret: PGPKeyRing, public: PGPKeyRing, where: String) {
        secret as PGPSecretKeyRing
        assertTrue(secret.encoded.contentEquals(PgpKeys.loadSecretKeyRing(ring.secretPath).encoded), "$where: the unselected secret ring changed")
        for (key in secret.secretKeys) PgpKeys.getPrivateKey(key, ring.password)
        assertTrue(public is PGPPublicKeyRing && public.encoded.contentEquals(ring.certificate.encoded), "$where: the unselected certificate changed")
    }

    @Test
    fun `each subkey operation on the second ring of a binary collection keeps the first ring byte for byte`() {
        forEachOperation { operation ->
            val a = fixtures.ring("First-$operation", signingSubkey = true)
            val b = fixtures.ring("Second-$operation", signingSubkey = true, password = a.password)
            val files = collection(listOf(a, b), armored = false, extraPublic = listOf(fixtures.other), publicArmored = true)

            fixtures.client.run(operation, keyPair(files, b), b)

            val secrets = files.secretFile.rings()
            val publics = files.publicFile.rings()
            assertEquals(2, secrets.size, "$operation: the secret file no longer holds both rings")
            assertEquals(3, publics.size, "$operation: the public file no longer holds every certificate")
            assertTrue(files.secretFile.packets().startsWith(files.secrets[0]), "$operation: the first secret ring's bytes changed")
            val publicPackets = files.publicFile.packets()
            assertTrue(publicPackets.startsWith(files.publics[0]), "$operation: the first certificate's bytes changed")
            assertTrue(publicPackets.endsWith(files.publics[2]), "$operation: the last certificate's bytes changed")
            assertUsable(a, secrets[0], publics[0], "$operation")
            assertBothEdited(operation, b, secrets[1], publics[1])
        }
    }

    @Test
    fun `each subkey operation on the first ring of an armored collection keeps the second ring`() {
        forEachOperation { operation ->
            val a = fixtures.ring("First-$operation", signingSubkey = true)
            val b = fixtures.ring("Second-$operation", signingSubkey = true, password = a.password)
            val files = collection(listOf(a, b), armored = true)

            fixtures.client.run(operation, keyPair(files, a), a)

            val secrets = files.secretFile.rings()
            val publics = files.publicFile.rings()
            assertEquals(2, secrets.size, "$operation: the secret file no longer holds both rings")
            assertEquals(2, publics.size, "$operation: the public file no longer holds both certificates")
            assertTrue(files.secretFile.packets().endsWith(files.secrets[1]), "$operation: the second secret ring's bytes changed")
            assertTrue(files.publicFile.packets().endsWith(files.publics[1]), "$operation: the second certificate's bytes changed")
            for (file in listOf(files.secretFile, files.publicFile)) {
                assertTrue(file.readText().startsWith("-----BEGIN PGP"), "$operation: ${file.name} lost its armor")
            }
            assertUsable(b, secrets[1], publics[1], "$operation")
            assertBothEdited(operation, a, secrets[0], publics[0])
        }
    }

    @Test
    fun `each subkey operation edits the ring with the selected fingerprint, not the first in the file`() {
        forEachOperation { operation ->
            val a = fixtures.ring("First-$operation", signingSubkey = true)
            val b = fixtures.ring("Second-$operation", signingSubkey = true)
            check(a.password != b.password)
            val files = collection(listOf(a, b), armored = true)

            fixtures.client.run(operation, keyPair(files, b), b)

            val secrets = files.secretFile.rings()
            val publics = files.publicFile.rings()
            assertTrue(files.secretFile.packets().startsWith(files.secrets[0]), "$operation: the first secret ring was edited")
            assertTrue(files.publicFile.packets().startsWith(files.publics[0]), "$operation: the first certificate was edited")
            assertBothEdited(operation, b, secrets[1], publics[1])
        }
    }

    @Test
    fun `when the public file cannot be written a subkey operation leaves the secret file as it was`() {
        forEachOperation { operation ->
            val a = fixtures.ring("First-$operation", signingSubkey = true)
            val b = fixtures.ring("Second-$operation", signingSubkey = true, password = a.password)
            val files = collection(listOf(a, b), armored = true)
            val before = files.secretFile.readBytes() to files.publicFile.readBytes()
            val failing = object : DurableWriter {
                override fun write(target: File, onTempCreated: (File) -> Unit, block: (OutputStream) -> Unit) {
                    if (target.canonicalFile == files.publicFile.canonicalFile) throw IOException("disk full")
                    DurableFiles.write(target, onTempCreated, block)
                }
            }

            assertFailsWith<IOException>("$operation") {
                PgpClient(failing).run(operation, keyPair(files, a), a)
            }

            assertTrue(before.first.contentEquals(files.secretFile.readBytes()), "$operation: the secret file kept the edit")
            assertTrue(before.second.contentEquals(files.publicFile.readBytes()), "$operation: the public file changed")
        }
    }

    @Test
    fun `a single-ring pair still gets each subkey operation in both files`() {
        forEachOperation { operation ->
            val a = fixtures.ring("Single-$operation", signingSubkey = true)
            val files = collection(listOf(a), armored = true)

            fixtures.client.run(operation, keyPair(files, a), a)

            val secret = files.secretFile.rings().single()
            val public = files.publicFile.rings().single()
            assertBothEdited(operation, a, secret, public)
        }
    }

    @Test
    fun `adding a subkey preserves the preamble in both armored files`() {
        val ring = fixtures.sender
        val files = collection(listOf(ring), armored = true)
        val preamble = "Key for Alice\n".toByteArray()
        val pair = listOf(files.secretFile, files.publicFile)
        for (file in pair) file.writeBytes(preamble + file.readBytes())

        fixtures.client.run(Operation.ADD, keyPair(files, ring), ring)

        for (file in pair) {
            assertTrue(file.readBytes().startsWith(preamble + "-----BEGIN PGP".toByteArray()), file.name)
        }
        assertBothEdited(Operation.ADD, ring, files.secretFile.rings().single(), files.publicFile.rings().single())
    }

    @Test
    fun `removing a secret subkey keeps the public-only subkey and its binding`() =
        editBesidePublicOnlySubkey(Operation.REMOVE)

    @Test
    fun `revoking a secret subkey keeps the public-only subkey and its binding`() =
        editBesidePublicOnlySubkey(Operation.REVOKE)

    // Guard: insertion already carries the extra public keys forward.
    @Test
    fun `adding a subkey keeps the public-only subkey and its binding`() =
        editBesidePublicOnlySubkey(Operation.ADD)

    /** Keep the signing subkey secret and put only the public packets of the encryption subkeys in the secret file. */
    private fun withPublicOnlySubkeys(ring: PgpMessageFixtures.Ring): Collection {
        val files = collection(listOf(ring), armored = false)
        val original = PgpKeys.loadSecretKeyRing(ring.secretPath)
        var secret = PGPSecretKeyRing(listOf(original.secretKey, ring.signingKey))
        for (key in ring.certificate.publicKeys) {
            if (key.isEncryptionKey) secret = PGPSecretKeyRing.insertOrReplacePublicKey(secret, key)
        }
        files.secretFile.writeBytes(secret.encoded)
        return files
    }

    private fun editBesidePublicOnlySubkey(operation: Operation) {
        val ring = fixtures.ring("Mixed", signingSubkey = true)
        val files = withPublicOnlySubkeys(ring)
        val extra = PgpKeys.loadSecretKeyRing(files.secretFile.path).extraPublicKeys.asSequence().single()

        fixtures.client.run(operation, keyPair(files, ring), ring)

        val secret = files.secretFile.rings().single() as PGPSecretKeyRing
        val public = files.publicFile.rings().single()
        val kept = assertNotNull(secret.extraPublicKeys.asSequence().singleOrNull(), "$operation lost the public-only subkey")
        assertTrue(kept.hasFingerprint(extra.fingerprint))
        for (edited in listOf(secret, public)) assertBindingsKept(extra, edited)
        assertBothEdited(operation, ring, secret, public)
    }

    private fun assertBindingsKept(original: PGPPublicKey, edited: PGPKeyRing) {
        val key = assertNotNull(edited.getPublicKey(original.fingerprint), "missing subkey ${original.keyID}")
        val before = original.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().toList()
        val after = key.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().toList()
        check(before.isNotEmpty())
        assertEquals(before.size, after.size, "binding count for ${original.keyID}")
        for (binding in before) {
            val kept = assertNotNull(after.singleOrNull { it.encoded.contentEquals(binding.encoded) }, "binding changed")
            assertTrue(fixtures.verifiesBinding(kept, edited.publicKey, key))
        }
    }

    @Test
    fun `revoking a public-only subkey edits both files or refuses without writing`() =
        editPublicOnlySubkey(Operation.REVOKE)

    @Test
    fun `removing a public-only subkey edits both files or refuses without writing`() =
        editPublicOnlySubkey(Operation.REMOVE)

    private fun editPublicOnlySubkey(operation: Operation) {
        // A second public-only subkey makes dropping all extra packets observable even on REMOVE.
        val ring = fixtures.ring("Mixed", signingSubkey = true, extraEncryptionSubkey = true)
        val files = withPublicOnlySubkeys(ring)
        val secret = PgpKeys.loadSecretKeyRing(files.secretFile.path)
        val extras = secret.extraPublicKeys.asSequence().toList()
        check(extras.size == 2)
        val (target, other) = extras
        val pair = keyPair(files, ring)
        val before = files.secretFile.readBytes() to files.publicFile.readBytes()

        try {
            fixtures.client.run(operation, pair, ring, target.keyID)
        } catch (failure: PGPException) {
            assertEquals(UNSAFE_KEY_EDIT, failure.message)
            assertTrue(before.first.contentEquals(files.secretFile.readBytes()), "refusal changed the secret file")
            assertTrue(before.second.contentEquals(files.publicFile.readBytes()), "refusal changed the public file")
            return
        }

        val editedSecret = files.secretFile.rings().single() as PGPSecretKeyRing
        val editedPublic = files.publicFile.rings().single() as PGPPublicKeyRing
        assertEquals(secret.size(), editedSecret.size())
        for (key in secret.secretKeys) {
            assertTrue(key.encoded.contentEquals(editedSecret.getSecretKey(key.keyID)?.encoded), "a secret key changed")
        }
        for (edited in listOf(editedSecret, editedPublic)) {
            for (key in listOf(ring.certificate.publicKey, ring.signingKey.publicKey)) {
                assertTrue(key.encoded.contentEquals(edited.getPublicKey(key.fingerprint)?.encoded), "lost or changed ${key.keyID}")
            }
            assertTrue(
                other.encoded.contentEquals(edited.getPublicKey(other.fingerprint)?.encoded),
                "$operation lost or changed the other public-only subkey in ${edited.javaClass.simpleName}",
            )
            if (operation == Operation.REMOVE) {
                assertNull(edited.getPublicKey(target.fingerprint), "the public-only subkey was not removed")
            } else {
                assertBindingsKept(target, edited)
                assertRevoked(edited, target.keyID, edited.javaClass.simpleName)
            }
            val expected = ring.certificate.size() - if (operation == Operation.REMOVE) 1 else 0
            assertEquals(expected, edited.publicKeys.asSequence().count())
        }
    }

    @Test
    fun `revoking a subkey keeps both bindings in the newer public file`() {
        val ring = fixtures.recipient
        val files = collection(listOf(ring), armored = false)
        val primary = ring.certificate.publicKey
        val key = ring.certificate.publicKeys.asSequence().single { !it.isMasterKey }
        val second = PGPSignatureGenerator(fixtures.signerBuilder(primary), primary).apply {
            init(PGPSignature.SUBKEY_BINDING, PgpKeys.getPrivateKey(ring.signingKey, ring.password))
            setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                setKeyFlags(true, KeyFlags.ENCRYPT_COMMS)
            }.generate())
        }.generateCertification(primary, key)
        check(fixtures.verifiesBinding(second, primary, key))
        val newer = PGPPublicKey.addCertification(key, second)
        files.publicFile.writeBytes(PGPPublicKeyRing.insertPublicKey(ring.certificate, newer).encoded)
        check(key.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().count() == 1)
        check(newer.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().count() == 2)

        fixtures.client.revokeSubkey(keyPair(files, ring), ring.password, key.keyID.toString())

        val public = files.publicFile.rings().single()
        assertRevoked(public, key.keyID, "the public file")
        assertBindingsKept(newer, public)
        val secret = files.secretFile.rings().single()
        assertRevoked(secret, key.keyID, "the secret file")
        assertBindingsKept(key, secret)
    }

    // --- key files --------------------------------------------------------------------------------

    private class Collection(
        val secretFile: File,
        val publicFile: File,
        val secrets: List<ByteArray>,
        val publics: List<ByteArray>,
    )

    /** One secret file and one public file, each holding [rings] in order, plus [extraPublic] at the end. */
    private fun collection(
        rings: List<PgpMessageFixtures.Ring>,
        armored: Boolean,
        extraPublic: List<PgpMessageFixtures.Ring> = emptyList(),
        publicArmored: Boolean = armored,
    ): Collection {
        val secrets = rings.map { PgpKeys.loadSecretKeyRing(it.secretPath).encoded }
        val publics = (rings + extraPublic).map { it.certificate.encoded }
        fun extension(armor: Boolean) = if (armor) "asc" else "pgp"
        val secretFile = File(dir, "subkeys-secret.${extension(armored)}").apply { writeKeyFile(secrets, armored) }
        val publicFile = File(dir, "subkeys-public.${extension(publicArmored)}").apply { writeKeyFile(publics, publicArmored) }
        return Collection(secretFile, publicFile, secrets, publics)
    }

    private fun File.writeKeyFile(rings: List<ByteArray>, armored: Boolean) {
        val packets = rings.reduce { a, b -> a + b }
        if (armored) {
            outputStream().use { out -> ArmoredOutputStream(out).use { it.write(packets) } }
        } else {
            writeBytes(packets)
        }
    }

    private fun File.packets(): ByteArray = inputStream().use { PGPUtil.getDecoderStream(it).readBytes() }

    private fun File.rings(): List<PGPKeyRing> =
        JcaPGPObjectFactory(packets()).asSequence().filterIsInstance<PGPKeyRing>().toList()

    private fun keyPair(collection: Collection, ring: PgpMessageFixtures.Ring): PgpKeyPair {
        val key = PgpKey(
            fileName = collection.secretFile.name,
            path = collection.secretFile.path,
            type = PgpKeyType.Secret,
            keyId = 0,
            creationTime = 0,
            expirationTime = null,
            isRevoked = false,
            algorithm = "EDDSA",
            bitStrength = 256,
            userIds = emptyList(),
            fingerprint = ring.verified.primaryFingerprint,
            isMaster = true,
            isSigningKey = true,
            isEncryptionKey = false,
        )
        return PgpKeyPair(publicKey = key.copy(type = PgpKeyType.Public, path = collection.publicFile.path), secretKey = key)
    }

    private fun ByteArray.startsWith(prefix: ByteArray) = size >= prefix.size && copyOfRange(0, prefix.size).contentEquals(prefix)
    private fun ByteArray.endsWith(suffix: ByteArray) = size >= suffix.size && copyOfRange(size - suffix.size, size).contentEquals(suffix)
}
