package ai.passman.pgp.service

import ai.passman.crypto.io.DurableFiles
import ai.passman.crypto.io.DurableWriter
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.domain.pgp.model.UserIdAction
import ai.passman.pgp.WrongPassphraseException
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpKeys
import ai.passman.pgp.utils.UNSAFE_KEY_EDIT
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPKeyRing
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider

/**
 * A user-id edit on one certificate of a key file that holds several. Only the selected ring may
 * change; every other ring keeps its exact packets, in the secret file and in the public file.
 */
class PgpUserIdCollectionTest {
    private val dir = Files.createTempDirectory("pgp-user-id-collection").toFile()
    private val fixtures = PgpMessageFixtures(dir)
    private val client = fixtures.client
    private val added = "Added <added@example.com>"
    private val preamble = "Key for Alice\n".toByteArray()

    @AfterTest
    fun cleanup() {
        dir.deleteRecursively()
    }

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
        val secretFile = File(dir, "collection-secret.${extension(armored)}").apply { writeKeyFile(secrets, armored) }
        val publicFile = File(dir, "collection-public.${extension(publicArmored)}").apply { writeKeyFile(publics, publicArmored) }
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

    private fun keyPair(collection: Collection, ring: PgpMessageFixtures.Ring) =
        keyPair(collection.secretFile, collection.publicFile, ring.verified.primaryFingerprint)

    private fun keyPair(secret: File, public: File, fingerprint: String): PgpKeyPair {
        val key = PgpKey(
            fileName = secret.name,
            path = secret.path,
            type = PgpKeyType.Secret,
            keyId = 0,
            creationTime = 0,
            expirationTime = null,
            isRevoked = false,
            algorithm = "EDDSA",
            bitStrength = 256,
            userIds = emptyList(),
            fingerprint = fingerprint,
            isMaster = true,
            isSigningKey = true,
            isEncryptionKey = false,
        )
        return PgpKeyPair(publicKey = key.copy(type = PgpKeyType.Public, path = public.path), secretKey = key)
    }

    private fun PGPPublicKey.hasVerifiedCertification(id: String, type: Int): Boolean =
        getSignaturesForID(id)?.asSequence().orEmpty().any { signature ->
            signature.signatureType == type && run {
                signature.init(JcaPGPContentVerifierBuilderProvider().setProvider(PgpHelper.BOUNCY_PROVIDER), this)
                signature.verifyCertification(id, this)
            }
        }

    private fun ByteArray.startsWith(prefix: ByteArray) = size >= prefix.size && copyOfRange(0, prefix.size).contentEquals(prefix)
    private fun ByteArray.endsWith(suffix: ByteArray) = size >= suffix.size && copyOfRange(size - suffix.size, size).contentEquals(suffix)

    @Test
    fun `adding a user id to the second ring of a binary secret collection keeps the other rings byte for byte`() {
        val a = fixtures.sender
        val b = fixtures.ring("Second", password = a.password)
        val files = collection(listOf(a, b), armored = false, extraPublic = listOf(fixtures.other), publicArmored = true)

        client.modifyUserId(keyPair(files, b), added, b.password, UserIdAction.ADD)

        val secrets = files.secretFile.rings()
        assertEquals(2, secrets.size, "the secret file no longer holds both rings")
        assertTrue(files.secretFile.packets().startsWith(files.secrets[0]), "the unselected secret ring changed")
        val editedSecret = secrets[1] as PGPSecretKeyRing
        assertTrue(editedSecret.publicKey.hasFingerprint(b.certificate.publicKey.fingerprint))
        assertTrue(editedSecret.publicKey.hasVerifiedCertification(added, PGPSignature.POSITIVE_CERTIFICATION))
        for (key in editedSecret.secretKeys) PgpKeys.getPrivateKey(key, b.password)

        val publics = files.publicFile.rings()
        assertEquals(3, publics.size, "the public file no longer holds every ring")
        val packets = files.publicFile.packets()
        assertTrue(packets.startsWith(files.publics[0]), "the ring before the selected one changed")
        assertTrue(packets.endsWith(files.publics[2]), "the ring after the selected one changed")
        assertTrue(publics[1].publicKey.hasFingerprint(b.certificate.publicKey.fingerprint))
        assertTrue(publics[1].publicKey.hasVerifiedCertification(added, PGPSignature.POSITIVE_CERTIFICATION))
    }

    @Test
    fun `a binary public collection is edited in place as well`() {
        val a = fixtures.sender
        val b = fixtures.ring("Second", password = a.password)
        val files = collection(listOf(a, b), armored = false)

        client.modifyUserId(keyPair(files, b), added, b.password, UserIdAction.ADD)

        for ((file, originals) in listOf(files.secretFile to files.secrets, files.publicFile to files.publics)) {
            val rings = file.rings()
            assertEquals(2, rings.size, "${file.name} no longer holds both rings")
            assertTrue(file.readBytes().startsWith(originals[0]), "the unselected ring in ${file.name} changed")
            assertTrue(rings[1].publicKey.hasVerifiedCertification(added, PGPSignature.POSITIVE_CERTIFICATION), file.name)
        }
    }

    @Test
    fun `every user id action on the first ring of an armored collection keeps the second ring`() {
        for (action in UserIdAction.entries) {
            val a = fixtures.ring("First-$action")
            val b = fixtures.ring("Second-$action")
            val files = collection(listOf(a, b), armored = true)
            val id = if (action == UserIdAction.ADD) added else a.certificate.publicKey.userIDs.next()

            client.modifyUserId(keyPair(files, a), id, a.password, action)

            for ((file, originals) in listOf(files.secretFile to files.secrets, files.publicFile to files.publics)) {
                val rings = file.rings()
                assertEquals(2, rings.size, "$action: ${file.name} no longer holds both rings")
                assertTrue(file.packets().endsWith(originals[1]), "$action: the unselected ring in ${file.name} changed")
                assertTrue(file.readText().startsWith("-----BEGIN PGP"), "$action: ${file.name} lost its armor")
                val primary = rings[0].publicKey
                assertTrue(primary.hasFingerprint(a.certificate.publicKey.fingerprint))
                when (action) {
                    UserIdAction.ADD -> assertTrue(primary.hasVerifiedCertification(id, PGPSignature.POSITIVE_CERTIFICATION))
                    UserIdAction.REVOKE -> assertTrue(primary.hasVerifiedCertification(id, PGPSignature.CERTIFICATION_REVOCATION))
                    UserIdAction.REMOVE -> assertFalse(primary.userIDs.asSequence().contains(id), "$action: the id is still there")
                }
            }
        }
    }

    @Test
    fun `adding a user id keeps the secret file's other id private`() =
        editWithOlderPublicFile(UserIdAction.ADD)

    @Test
    fun `revoking a user id keeps the id found only in the secret file`() =
        editWithOlderPublicFile(UserIdAction.REVOKE)

    @Test
    fun `removing a user id keeps the id found only in the secret file`() =
        editWithOlderPublicFile(UserIdAction.REMOVE)

    private fun editWithOlderPublicFile(action: UserIdAction) {
        val original = fixtures.historicalSigner()
        val newer = fixtures.withSecondUserId(original)
        val secret = File(newer.secretPath)
        val public = File(original.publicPath)
        val first = public.rings().single().publicKey.userIDs.asSequence().single()
        val second = secret.rings().single().publicKey.userIDs.asSequence().single { it != first }
        val pair = keyPair(secret, public, original.verified.primaryFingerprint)

        client.modifyUserId(pair, if (action == UserIdAction.ADD) added else first, newer.password, action)

        for (file in listOf(public, secret)) {
            val primary = file.rings().single().publicKey
            val expected = buildSet {
                if (action != UserIdAction.REMOVE) add(first)
                if (file == secret) add(second)
                if (action == UserIdAction.ADD) add(added)
            }
            assertEquals(expected, primary.userIDs.asSequence().toSet(), file.name)
            for (id in expected) {
                assertTrue(primary.hasVerifiedCertification(id, PGPSignature.POSITIVE_CERTIFICATION), "${file.name}: $id")
            }
            if (action == UserIdAction.REVOKE) {
                assertTrue(primary.hasVerifiedCertification(first, PGPSignature.CERTIFICATION_REVOCATION), file.name)
            }
        }
    }

    @Test
    fun `the edited ring is the one with the selected fingerprint, not the first in the file`() {
        val a = fixtures.sender
        val b = fixtures.ring("Second")
        check(a.password != b.password)
        val files = collection(listOf(a, b), armored = false, publicArmored = true)

        client.modifyUserId(keyPair(files, b), added, b.password, UserIdAction.ADD)

        val publics = files.publicFile.rings()
        assertFalse(publics[0].publicKey.userIDs.asSequence().contains(added), "the first ring was edited")
        assertTrue(publics[1].publicKey.hasVerifiedCertification(added, PGPSignature.POSITIVE_CERTIFICATION))
        assertTrue(files.secretFile.packets().startsWith(files.secrets[0]))
    }

    @Test
    fun `a fingerprint the files do not hold is refused before anything is written`() {
        val a = fixtures.sender
        val b = fixtures.ring("Second", password = a.password)
        val files = collection(listOf(a, b), armored = false, publicArmored = true)
        val before = files.secretFile.readBytes() to files.publicFile.readBytes()

        assertFailsWith<Exception> {
            client.modifyUserId(keyPair(files, fixtures.other), added, a.password, UserIdAction.ADD)
        }

        assertTrue(before.first.contentEquals(files.secretFile.readBytes()), "the secret file changed")
        assertTrue(before.second.contentEquals(files.publicFile.readBytes()), "the public file changed")
    }

    @Test
    fun `adding a user id preserves the preamble in both armored files`() {
        val ring = fixtures.sender
        val files = collection(listOf(ring), armored = true)
        val pair = listOf(files.secretFile, files.publicFile)
        for (file in pair) file.writeBytes(preamble + file.readBytes())

        client.modifyUserId(keyPair(files, ring), added, ring.password, UserIdAction.ADD)

        for (file in pair) {
            assertTrue(file.readBytes().startsWith(preamble + "-----BEGIN PGP".toByteArray()), file.name)
            val primary = file.rings().single().publicKey
            assertTrue(primary.hasVerifiedCertification(added, PGPSignature.POSITIVE_CERTIFICATION), file.name)
        }
    }

    @Test
    fun `changing the passphrase preserves the armored key preamble`() {
        val ring = fixtures.sender
        val files = collection(listOf(ring), armored = true)
        val public = preamble + files.publicFile.readBytes()
        files.publicFile.writeBytes(public)
        files.secretFile.writeBytes(preamble + files.secretFile.readBytes())

        client.changePassword(keyPair(files, ring), ring.password, "new-password")

        assertTrue(public.contentEquals(files.publicFile.readBytes()), "the public file changed")
        assertTrue(files.secretFile.readBytes().startsWith(preamble + "-----BEGIN PGP".toByteArray()))
        val secret = files.secretFile.rings().single() as PGPSecretKeyRing
        assertTrue(secret.publicKey.hasFingerprint(ring.certificate.publicKey.fingerprint))
        assertEquals(ring.certificate.size(), secret.size())
        for (key in secret.secretKeys) {
            PgpKeys.getPrivateKey(key, "new-password")
            assertFailsWith<WrongPassphraseException> { PgpKeys.getPrivateKey(key, ring.password) }
        }
    }

    // Guard: an earlier PGP marker cannot be treated as ordinary preamble text.
    @Test
    fun `a PGP begin line before the key block is refused without changing either file`() {
        val ring = fixtures.sender
        val files = collection(listOf(ring), armored = true)
        val pair = keyPair(files, ring)
        val secret = files.secretFile.readBytes()
        val public = files.publicFile.readBytes()
        val earlier = listOf("-----BEGIN PGP MESSAGE-----\n\n".toByteArray(), File(fixtures.other.publicPath).readBytes())
        for (prefix in earlier) {
            for (file in listOf(files.secretFile, files.publicFile)) {
                files.secretFile.writeBytes(secret)
                files.publicFile.writeBytes(public)
                file.writeBytes(preamble + prefix + file.readBytes())
                val before = files.secretFile.readBytes() to files.publicFile.readBytes()

                fun assertRefused(edit: () -> Unit): PGPException {
                    val failure = assertFailsWith<PGPException>(file.name, edit)
                    assertTrue(before.first.contentEquals(files.secretFile.readBytes()), "the secret file changed")
                    assertTrue(before.second.contentEquals(files.publicFile.readBytes()), "the public file changed")
                    return failure
                }

                val userId = assertRefused { client.modifyUserId(pair, added, ring.password, UserIdAction.ADD) }
                assertEquals(UNSAFE_KEY_EDIT, userId.message)
                val subkey = assertRefused { client.addSubKey(pair, ring.password, "RSA", 3072, KeyFlags.ENCRYPT_COMMS, 0) }
                assertEquals(UNSAFE_KEY_EDIT, subkey.message)
                if (file == files.secretFile) {
                    assertRefused { client.changePassword(pair, ring.password, "new-password") }
                }
            }
        }
    }

    // Bouncy Castle starts an armor header at any line that begins with a dash, and only after a
    // real line break. A preamble this code would read differently from the library is refused.
    @Test
    fun `a preamble the armor reader would not skip the same way is refused without changing either file`() {
        val ring = fixtures.sender
        val files = collection(listOf(ring), armored = true)
        val pair = keyPair(files, ring)
        val secret = files.secretFile.readBytes()
        val public = files.publicFile.readBytes()
        val prefixes = mapOf(
            "a preamble line that begins with a dash" to "Key for Alice\n- exported by hand\n".toByteArray(),
            "a header that follows a next-line control character, not a line feed" to
                "Key for Alice".toByteArray() + byteArrayOf(0x85.toByte()),
        )
        for ((case, prefix) in prefixes) {
            for (file in listOf(files.secretFile, files.publicFile)) {
                files.secretFile.writeBytes(secret)
                files.publicFile.writeBytes(public)
                file.writeBytes(prefix + file.readBytes())
                val before = files.secretFile.readBytes() to files.publicFile.readBytes()

                val failure = assertFailsWith<PGPException>("$case, ${file.name}") {
                    client.modifyUserId(pair, added, ring.password, UserIdAction.ADD)
                }
                assertEquals(UNSAFE_KEY_EDIT, failure.message, case)
                assertTrue(before.first.contentEquals(files.secretFile.readBytes()), "$case: the secret file changed")
                assertTrue(before.second.contentEquals(files.publicFile.readBytes()), "$case: the public file changed")
            }
        }
    }

    @Test
    fun `a key file with content beyond what it can account for is refused before anything is written`() {
        val a = fixtures.sender
        val single = collection(listOf(a), armored = true)
        val secret = single.secretFile.readBytes()
        val public = single.publicFile.readBytes()
        val tails = listOf(
            // A second armored block, which the listing never reads.
            "secret: second armored block" to (single.secretFile to File(fixtures.other.secretPath).readBytes()),
            "public: second armored block" to (single.publicFile to File(fixtures.other.publicPath).readBytes()),
        )
        for ((name, change) in tails) {
            val (file, tail) = change
            single.secretFile.writeBytes(secret)
            single.publicFile.writeBytes(public)
            file.writeBytes(file.readBytes() + tail)
            val before = single.secretFile.readBytes() to single.publicFile.readBytes()

            assertFailsWith<Exception>(name) {
                client.modifyUserId(keyPair(single, a), added, a.password, UserIdAction.ADD)
            }

            assertTrue(before.first.contentEquals(single.secretFile.readBytes()), "$name: the secret file changed")
            assertTrue(before.second.contentEquals(single.publicFile.readBytes()), "$name: the public file changed")
        }

        // Binary, with bytes after the last ring that are not a packet.
        val binary = collection(listOf(a), armored = false, publicArmored = true)
        binary.secretFile.writeBytes(binary.secretFile.readBytes() + "trailing".toByteArray())
        val before = binary.secretFile.readBytes() to binary.publicFile.readBytes()
        assertFailsWith<Exception>("binary trailing bytes") {
            client.modifyUserId(keyPair(binary, a), added, a.password, UserIdAction.ADD)
        }
        assertTrue(before.first.contentEquals(binary.secretFile.readBytes()), "trailing bytes: the secret file changed")
        assertTrue(before.second.contentEquals(binary.publicFile.readBytes()), "trailing bytes: the public file changed")
    }

    @Test
    fun `a wrong passphrase leaves both files of a collection untouched`() {
        val a = fixtures.sender
        val b = fixtures.ring("Second")
        check(a.password != b.password)
        val files = collection(listOf(a, b), armored = true)
        val before = files.secretFile.readBytes() to files.publicFile.readBytes()

        assertFailsWith<WrongPassphraseException> {
            client.modifyUserId(keyPair(files, b), added, a.password, UserIdAction.ADD)
        }

        assertTrue(before.first.contentEquals(files.secretFile.readBytes()))
        assertTrue(before.second.contentEquals(files.publicFile.readBytes()))
    }

    @Test
    fun `when the public file cannot be written the secret file is left as it was`() {
        val a = fixtures.sender
        val files = collection(listOf(a), armored = true)
        val before = files.secretFile.readBytes() to files.publicFile.readBytes()
        val failing = object : DurableWriter {
            override fun write(target: File, onTempCreated: (File) -> Unit, block: (OutputStream) -> Unit) {
                if (target.canonicalFile == files.publicFile.canonicalFile) throw IOException("disk full")
                DurableFiles.write(target, onTempCreated, block)
            }
        }

        assertFailsWith<IOException> {
            PgpClient(failing).modifyUserId(keyPair(files, a), added, a.password, UserIdAction.ADD)
        }

        assertTrue(before.first.contentEquals(files.secretFile.readBytes()), "the secret file kept the edit")
        assertTrue(before.second.contentEquals(files.publicFile.readBytes()), "the public file changed")
    }

    @Test
    fun `the public write failure carries the secret restore failure as suppressed`() {
        // Guard: a second failure during rollback must leave the original error available to the caller.
        val ring = fixtures.sender
        val files = collection(listOf(ring), armored = true)
        val original = files.secretFile.readBytes()
        val publicFailure = IOException("public write failed")
        val restoreFailure = IOException("secret restore failed")
        val failing = object : DurableWriter {
            var wroteSecret = false

            override fun write(target: File, onTempCreated: (File) -> Unit, block: (OutputStream) -> Unit) {
                if (target.canonicalFile == files.publicFile.canonicalFile) throw publicFailure
                assertEquals(files.secretFile.canonicalFile, target.canonicalFile)
                if (wroteSecret) {
                    val restore = ByteArrayOutputStream().apply(block)
                    assertTrue(original.contentEquals(restore.toByteArray()), "restore did not write the original bytes")
                    throw restoreFailure
                }
                DurableFiles.write(target, onTempCreated, block)
                wroteSecret = true
            }
        }

        val thrown = assertFailsWith<IOException> {
            PgpClient(failing).modifyUserId(keyPair(files, ring), added, ring.password, UserIdAction.ADD)
        }

        assertSame(publicFailure, thrown)
        assertSame(restoreFailure, thrown.suppressed.single())
    }

    @Test
    fun `a single-ring pair still gains its user id in both files`() {
        val a = fixtures.sender
        val files = collection(listOf(a), armored = true)

        client.modifyUserId(keyPair(files, a), added, a.password, UserIdAction.ADD)

        for (file in listOf(files.secretFile, files.publicFile)) {
            val ring = file.rings().single()
            assertTrue(ring.publicKey.hasVerifiedCertification(added, PGPSignature.POSITIVE_CERTIFICATION), file.name)
        }
        assertTrue(files.publicFile.rings().single() is PGPPublicKeyRing)
    }
}
