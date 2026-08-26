package ai.passman.keystore

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.crypto.io.DurableWriter
import ai.passman.keystore.model.Keystore
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import java.io.File
import java.io.OutputStream
import java.nio.file.Files
import javax.crypto.Cipher
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

@OptIn(ExperimentalEncodingApi::class)
class JvmKeyStoreClientHardeningTest {
    private val client = JvmKeyStoreClient()

    @Test
    fun `encryptData roundtrips new format with RSA key`() {
        val keys = KeyService.createRSAKeys()

        val encrypted = requireSuccess(client.encryptData(keys.public, "RSA envelope", "rsa-aad".encodeToByteArray()))

        val payload = Base64.decode(encrypted.ciphertextOrPath)
        assertTrue(payload.copyOfRange(0, 4).contentEquals("PMKS".encodeToByteArray()))
        val decrypted = requireSuccess(client.decryptData(keys.private, encrypted.ciphertextOrPath, "rsa-aad"))
        assertEquals("RSA envelope", decrypted)
    }

    @Test
    fun `encryptData roundtrips new format with AES key`() {
        val key = KeyService.createAESKey()

        val encrypted = requireSuccess(client.encryptData(key, "AES envelope", "aes-aad".encodeToByteArray()))

        val decrypted = requireSuccess(client.decryptData(key, encrypted.ciphertextOrPath, "aes-aad"))
        assertEquals("AES envelope", decrypted)
    }

    @Test
    fun `decryptData rejects tampered new-format ciphertext`() {
        val key = KeyService.createAESKey()
        val encrypted = requireSuccess(client.encryptData(key, "tamper me", "aad".encodeToByteArray()))
        val tampered = Base64.decode(encrypted.ciphertextOrPath).also {
            it[it.lastIndex] = (it.last().toInt() xor 1).toByte()
        }

        assertIs<Outcome.Error>(client.decryptData(key, Base64.encode(tampered), "aad"))
    }

    @Test
    fun `decryptData reads legacy bare-cipher blob`() {
        val key = KeyService.createAESKey()
        val plaintext = "legacy ciphertext"
        val legacy = Cipher.getInstance(key.algorithm, "BC").apply {
            init(Cipher.ENCRYPT_MODE, key)
        }.doFinal(plaintext.encodeToByteArray())

        val decrypted = requireSuccess(client.decryptData(key, Base64.encode(legacy), ""))
        assertEquals(plaintext, decrypted)
    }

    /**
     * The identity key must survive a password change.
     *
     * It did not. `changeKeystorePassword` called `KeyStore.load(null, oldPassword)` on the store it
     * had just read, which is the API's way of initialising an *empty* keystore: every entry was
     * discarded before the copy loop ran, the file was replaced with an empty PKCS#12, and the method
     * returned `Outcome.Success`. The account's only RSA identity was gone with no error anywhere.
     */
    @Test
    fun `changeKeystorePassword preserves the key entry under the new password`() {
        val dir = Files.createTempDirectory("keystore-rekey").toFile()
        try {
            val keystore = client.createKeyStore(KeyStoreType.PKCS12, dir.absolutePath, "a.pfx", "old-pw").getOrThrow()
            client.addKeystoreKey(keystore, "passmanMain", "old-pw", KeystoreKeyAlgorithm.RSA).getOrThrow()
            val originalKey = client.unwrapKey(
                client.getKeyStoreInfo(keystore).getOrThrow(),
                "passmanMain",
                "old-pw".toCharArray(),
            )
            assertNotNull(originalKey)

            val outcome = client.changeKeystorePassword(dir.absolutePath, "a.pfx", KeyStoreType.PKCS12, "old-pw", "new-pw")

            assertIs<Outcome.Success<Unit>>(outcome)
            val reloaded = client.getKeyStoreInfo(keystore.copy(password = "new-pw")).getOrThrow()
            assertEquals(
                listOf("passmanmain"),
                reloaded.aliases().toList(),
                "the re-keyed store must still hold the identity key",
            )
            assertContentEquals(
                originalKey.encoded,
                client.unwrapKey(reloaded, "passmanMain", "new-pw".toCharArray())?.encoded,
                "the re-keyed store must hold the SAME private key, not a fresh one",
            )
            assertNull(
                client.getKeyStoreInfo(keystore.copy(password = "old-pw")).getOrNull(),
                "the old password must no longer open the store",
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    /** A failed re-key must leave the original file openable, not a half-written replacement. */
    @Test
    fun `changeKeystorePassword with the wrong old password leaves the store untouched`() {
        val dir = Files.createTempDirectory("keystore-rekey-fail").toFile()
        try {
            val keystore = client.createKeyStore(KeyStoreType.PKCS12, dir.absolutePath, "a.pfx", "old-pw").getOrThrow()
            client.addKeystoreKey(keystore, "passmanMain", "old-pw", KeystoreKeyAlgorithm.RSA).getOrThrow()
            val before = File(dir, "a.pfx").readBytes()

            val outcome = client.changeKeystorePassword(dir.absolutePath, "a.pfx", KeyStoreType.PKCS12, "wrong-pw", "new-pw")

            assertIs<Outcome.Error>(outcome)
            assertContentEquals(before, File(dir, "a.pfx").readBytes(), "the .pfx must be byte-identical")
            assertNotNull(
                client.unwrapKey(client.getKeyStoreInfo(keystore).getOrThrow(), "passmanMain", "old-pw".toCharArray()),
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun <T : Any> requireSuccess(outcome: Outcome<T>): T = when (outcome) {
        is Outcome.Success -> outcome.value
        is Outcome.Error -> error(outcome.message)
    }

    // --- durable writes (#6) --------------------------------------------------------------------

    /**
     * A durable write that dies after its block has run — a full disk or a power cut, from here.
     *
     * It stages into a throwaway file and never touches [target], which is exactly what
     * `DurableFiles` does on a failure. That is what makes the assertions below mean something: a
     * client still opening the live `.pfx` with a truncating stream never calls this at all, damages
     * the real file, and fails the test. The real path cannot be made to fail on its own —
     * `KeyStore.store` does not throw through the public API (a wrong password fails at *load*), and
     * `createKeyStore` resolves its `KeyStore` internally, so there is nothing to stub. See
     * [DurableWriter].
     */
    private class ThrowsAfterWriting : DurableWriter {
        override fun write(target: File, onTempCreated: (File) -> Unit, block: (OutputStream) -> Unit) {
            val scratch = Files.createTempFile("discarded", ".tmp").toFile()
            try {
                scratch.outputStream().use { block(it) }
            } finally {
                scratch.delete()
            }
            error("disk full")
        }
    }

    private fun keystoreDir(): File = Files.createTempDirectory("keystore-durable").toFile()

    private fun seed(dir: File, name: String, password: String, alias: String): Keystore {
        val created = client.createKeyStore(KeyStoreType.PKCS12, dir.path, name, password, null).getOrThrow()
        assertTrue(client.addKeystoreKey(created, alias, password, KeystoreKeyAlgorithm.RSA).getOrThrow())
        return created
    }

    /** Opens the file from disk, so every assertion below is about what was actually published. */
    private fun aliasesOf(dir: File, name: String, password: String): List<String> =
        client.getKeyStoreInfo(Keystore(path = dir.path, name = name, password = password))
            .getOrThrow()
            .aliases()
            .toList()

    /**
     * The failure this task exists for. Before, `addKeystoreKey` opened the live `.pfx` with a
     * truncating stream, so a throw part-way left a partial keystore where the only copy had been.
     *
     * Asserts the **new** alias is absent, not that the old one is present: `addKeystoreKey` adds
     * without removing, so "the original alias is still there" is true whether the write succeeded or
     * not and would pass against the unfixed code.
     */
    @Test
    fun `a failed addKeystoreKey leaves the previous keystore loadable and unchanged`() {
        val dir = keystoreDir()
        val keystore = seed(dir, "work.pfx", "pw", "first")
        val failing = JvmKeyStoreClient(durable = ThrowsAfterWriting())

        assertTrue(failing.addKeystoreKey(keystore, "second", "pw", KeystoreKeyAlgorithm.RSA).isFailure)

        val aliases = aliasesOf(dir, "work.pfx", "pw")
        assertTrue(aliases.contains("first"), "the keystore must still open and hold what it had")
        assertFalse(aliases.contains("second"), "the failed write must not have landed")
    }

    /** Same shape, mirrored: the deleted alias must survive a failed delete. */
    @Test
    fun `a failed deleteKeyStoreKey leaves the alias in place`() {
        val dir = keystoreDir()
        val keystore = seed(dir, "work.pfx", "pw", "first")
        val failing = JvmKeyStoreClient(durable = ThrowsAfterWriting())

        // Propagates rather than returning false, which is what it did before this change too.
        assertFailsWith<IllegalStateException> { failing.deleteKeyStoreKey(keystore, "first") }

        assertTrue(aliasesOf(dir, "work.pfx", "pw").contains("first"), "a failed delete must not remove it")
    }

    @Test
    fun `a failed createKeyStore leaves no keystore behind`() {
        val dir = keystoreDir()
        val failing = JvmKeyStoreClient(durable = ThrowsAfterWriting())

        assertTrue(failing.createKeyStore(KeyStoreType.PKCS12, dir.path, "work.pfx", "pw", null).isFailure)

        assertFalse(File(dir, "work.pfx").exists(), "a half-written store must not be published")
    }

    /**
     * Guards a future regression rather than proving this change worked: today's code writes no temp
     * at all, so the absence of one passes either way.
     */
    @Test
    fun `a successful write leaves no temp behind`() {
        val dir = keystoreDir()
        seed(dir, "work.pfx", "pw", "first")

        assertEquals(listOf("work.pfx"), dir.list()!!.sorted())
    }

    /**
     * The binding half of the duplicate refusal. `LocalKeystoreRepository` checks too, but it does so
     * before the RSA keygen and therefore before this lock is held — so a second create or an inbound
     * unbundle can land the name in between, and only a check here sees it. This is the one that
     * actually closes the race; the repository's is a courtesy that saves a keygen.
     */
    @Test
    fun `createKeyStore refuses a name that is already taken`() {
        val dir = keystoreDir()
        seed(dir, "work.pfx", "pw", "first")
        val before = File(dir, "work.pfx").readBytes()

        assertTrue(client.createKeyStore(KeyStoreType.PKCS12, dir.path, "work.pfx", "other", null).isFailure)

        assertContentEquals(before, File(dir, "work.pfx").readBytes(), "the existing keystore is untouched")
        assertTrue(aliasesOf(dir, "work.pfx", "pw").contains("first"))
    }

    /** An empty `.pfx` from an old failed create must not squat the name forever. */
    @Test
    fun `createKeyStore ignores a zero byte husk`() {
        val dir = keystoreDir()
        File(dir, "work.pfx").createNewFile()

        client.createKeyStore(KeyStoreType.PKCS12, dir.path, "work.pfx", "pw", null).getOrThrow()

        assertTrue(File(dir, "work.pfx").length() > 0L)
    }

    /**
     * Asserted on a bare create, **before** any key is added. `seed` adds one, and the add path does
     * its own durable replace - which would republish the file owner-only and hide an umask-created
     * store underneath.
     */
    @Test
    fun `the created keystore is owner only`() {
        val dir = keystoreDir()
        client.createKeyStore(KeyStoreType.PKCS12, dir.path, "work.pfx", "pw", null).getOrThrow()

        assertEquals(
            setOf(
                java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                java.nio.file.attribute.PosixFilePermission.OWNER_WRITE,
            ),
            Files.getPosixFilePermissions(File(dir, "work.pfx").toPath()),
        )
    }

}
