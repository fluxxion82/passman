package ai.passman.keystore

import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.keystore.exception.KeystoreAliasConflict
import ai.passman.keystore.model.Keystore
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.file.Files
import java.security.KeyStore
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class JvmKeyStoreClientAddKeyTest {
    private val client = JvmKeyStoreClient()
    private val alias = "original"
    private val keyPassword = "key-password"
    private lateinit var tempDir: File
    private lateinit var keystore: Keystore
    private val file get() = File(keystore.path, keystore.name)

    @BeforeTest
    fun setUp() {
        tempDir = Files.createTempDirectory("keystore-add-key").toFile()
        // The directory lock lives beside the store directory, so keep both under tempDir.
        keystore = client.createKeyStore(
            KeyStoreType.PKCS12, File(tempDir, "stores").absolutePath, "test.pfx", "store-password",
        ).getOrThrow()
    }

    @AfterTest
    fun tearDown() {
        tempDir.deleteRecursively()
    }

    @Test
    fun rejectsRsaOverRsa() {
        assertKeyPreserved(KeystoreKeyAlgorithm.RSA, KeystoreKeyAlgorithm.RSA)
    }

    @Test
    fun rejectsAesOverAes() {
        assertKeyPreserved(KeystoreKeyAlgorithm.AES, KeystoreKeyAlgorithm.AES)
    }

    @Test
    fun rejectsAesOverRsa() {
        assertKeyPreserved(KeystoreKeyAlgorithm.RSA, KeystoreKeyAlgorithm.AES)
    }

    @Test
    fun rejectsAliasWithDifferentCase() {
        assertKeyPreserved(KeystoreKeyAlgorithm.AES, KeystoreKeyAlgorithm.AES, newAlias = "Original")
    }

    @Test
    fun rejectsTrustedCertificateAlias() {
        addOriginalKey(KeystoreKeyAlgorithm.RSA)
        val store = reopen()
        val certificate = assertNotNull(store.getCertificate(alias))
        val trustedAlias = "trusted"
        // Use the same provider order as the client when writing the SUN PKCS#12 store.
        BouncyCastleRegistry.demoted {
            store.setCertificateEntry(trustedAlias, certificate)
            file.outputStream().use { store.store(it, keystore.password.toCharArray()) }
        }
        val loaded = reopen()
        assertTrue(loaded.isCertificateEntry(trustedAlias), "The trusted alias must survive reopening")
        val original = encodedKey(loaded)
        val before = file.readBytes()

        val result = client.addKeystoreKey(keystore, trustedAlias, keyPassword, KeystoreKeyAlgorithm.AES)

        assertEquals(trustedAlias, assertIs<KeystoreAliasConflict>(result.exceptionOrNull()).alias)
        assertContentEquals(before, file.readBytes())
        val reopened = reopen()
        assertTrue(reopened.isCertificateEntry(trustedAlias))
        assertEquals(certificate, reopened.getCertificate(trustedAlias))
        assertContentEquals(original, encodedKey(reopened))
    }

    @Test
    fun rejectsWrongStorePassword() {
        addOriginalKey(KeystoreKeyAlgorithm.AES)
        val before = file.readBytes()

        val result = client.addKeystoreKey(
            keystore.copy(password = "wrong-password"), "new", keyPassword, KeystoreKeyAlgorithm.AES,
        )

        assertIs<IOException>(result.exceptionOrNull())
        assertContentEquals(before, file.readBytes())
    }

    @Test
    fun rejectsMissingStoreWithoutCreatingIt() {
        assertTrue(file.delete())

        val result = client.addKeystoreKey(keystore, "new", keyPassword, KeystoreKeyAlgorithm.AES)

        assertIs<FileNotFoundException>(result.exceptionOrNull())
        assertFalse(file.exists())
    }

    @Test
    fun addsReadableKeyUnderNewAlias() {
        addOriginalKey(KeystoreKeyAlgorithm.AES)

        val result = client.addKeystoreKey(keystore, "new", keyPassword, KeystoreKeyAlgorithm.AES)

        assertTrue(result.getOrThrow())
        val added = assertNotNull(client.unwrapKey(reopen(), "new", keyPassword.toCharArray()))
        assertEquals("AES", added.algorithm)
    }

    private fun assertKeyPreserved(
        existing: KeystoreKeyAlgorithm,
        requested: KeystoreKeyAlgorithm,
        newAlias: String = alias,
    ) {
        addOriginalKey(existing)
        val loaded = reopen()
        assertTrue(loaded.containsAlias(newAlias))
        val original = encodedKey(loaded)
        val before = file.readBytes()

        val result = client.addKeystoreKey(keystore, newAlias, keyPassword, requested)

        assertEquals(newAlias, assertIs<KeystoreAliasConflict>(result.exceptionOrNull()).alias)
        assertContentEquals(before, file.readBytes())
        assertContentEquals(original, encodedKey(reopen()))
    }

    private fun addOriginalKey(algorithm: KeystoreKeyAlgorithm) {
        assertTrue(client.addKeystoreKey(keystore, alias, keyPassword, algorithm).getOrThrow())
    }

    private fun reopen(): KeyStore = client.getKeyStoreInfo(keystore).getOrThrow()

    private fun encodedKey(store: KeyStore): ByteArray =
        assertNotNull(client.unwrapKey(store, alias, keyPassword.toCharArray())?.encoded)
}
