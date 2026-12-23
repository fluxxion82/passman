package ai.passman.repo.keystore

import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm.AES
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm.RSA
import ai.passman.keystore.JvmKeyStoreClient
import ai.passman.keystore.model.Keystore
import ai.passman.repo.keystore.Pkcs12Fixtures.ENTRY_PASSWORD
import ai.passman.repo.keystore.Pkcs12Fixtures.STORE_PASSWORD
import ai.passman.repo.keystore.Pkcs12Fixtures.WRONG_PASSWORD
import ai.passman.repo.keystore.Pkcs12Lookup.KEY
import ai.passman.repo.keystore.Pkcs12Lookup.NULL
import ai.passman.repo.keystore.Pkcs12Lookup.REJECTED
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.Key
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Provider
import java.security.Security
import java.security.UnrecoverableKeyException
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

private enum class Pkcs12Lookup { KEY, REJECTED, NULL }

class Pkcs12ProviderCharacterizationTest {
    private val client = JvmKeyStoreClient()
    private val sun = checkNotNull(Security.getProvider("SUN"))
    private val bc = BouncyCastleRegistry.provider

    private data class Reads(val entry: Pkcs12Lookup, val store: Pkcs12Lookup, val wrong: Pkcs12Lookup)

    private data class Row(
        val writer: Provider,
        val alias: String,
        val password: String,
        val reader: Provider,
        val expected: Reads?,
    )

    @Test
    fun providerMatrix() {
        val same = STORE_PASSWORD
        val different = ENTRY_PASSWORD
        val loadFails: Reads? = null
        // Every Reads row loads with the alias present. KEY means the original encoded bytes.
        val rows = listOf(
            Row(sun, "rsa", same, sun, Reads(KEY, KEY, REJECTED)),
            Row(sun, "rsa", same, bc, Reads(KEY, KEY, KEY)),
            Row(sun, "rsa", different, sun, Reads(KEY, REJECTED, REJECTED)),
            Row(sun, "rsa", different, bc, loadFails),
            Row(sun, "aes", same, sun, Reads(KEY, KEY, REJECTED)),
            Row(sun, "aes", same, bc, loadFails),
            Row(sun, "aes", different, sun, Reads(KEY, REJECTED, REJECTED)),
            Row(sun, "aes", different, bc, loadFails),
            Row(bc, "rsa", same, sun, Reads(KEY, KEY, REJECTED)),
            Row(bc, "rsa", same, bc, Reads(KEY, KEY, KEY)),
            Row(bc, "rsa", different, sun, Reads(REJECTED, KEY, REJECTED)),
            Row(bc, "rsa", different, bc, Reads(KEY, KEY, KEY)),
            Row(bc, "aes", same, sun, Reads(REJECTED, REJECTED, REJECTED)),
            Row(bc, "aes", same, bc, Reads(KEY, KEY, KEY)),
            Row(bc, "aes", different, sun, Reads(REJECTED, REJECTED, REJECTED)),
            Row(bc, "aes", different, bc, Reads(KEY, KEY, KEY)),
        )

        val source = sun.matchingProvider { load(Base64.decode(Pkcs12Fixtures.sunMixed.encoded)) }
        val writes = rows.groupBy { Triple(it.writer, it.alias, it.password) }
        for ((write, readers) in writes) {
            val (writer, alias, password) = write
            val (key, chain) = sun.matchingProvider {
                val key = assertNotNull(source.getKey(alias, ENTRY_PASSWORD.toCharArray()))
                key to source.getCertificateChain(alias)
            }
            val bytes = writer.matchingProvider {
                val store = KeyStore.getInstance("PKCS12", writer)
                store.load(null, STORE_PASSWORD.toCharArray())
                store.setKeyEntry(alias, key, password.toCharArray(), chain)
                ByteArrayOutputStream().apply { store.store(this, STORE_PASSWORD.toCharArray()) }.toByteArray()
            }

            for (row in readers) {
                row.reader.matchingProvider {
                    if (row.expected == null) {
                        assertFailsWith<IOException>(row.toString()) { load(bytes) }
                    } else {
                        val store = load(bytes)
                        assertTrue(store.containsAlias(alias), row.toString())
                        val actual = reads(password, { store.getKey(alias, it) }) { recovered ->
                            assertKeyBytes(key.encoded, recovered)
                        }
                        assertEquals(row.expected, actual, row.toString())
                    }
                }
            }
        }
    }

    @Test
    fun initialAndAddedKeysReopenThroughClient() = inTempDirectory { root ->
        for (algorithm in listOf(RSA, AES)) {
            val initial = algorithm.name.lowercase()
            val file = client.createKeyStore(
                KeyStoreType.PKCS12, File(root, "stores").absolutePath, "$initial.pfx", STORE_PASSWORD,
                KeystoreKey(initial, ENTRY_PASSWORD, algorithm),
            ).getOrThrow()
            val original = bc.load(File(file.path, file.name).readBytes())
            val key = assertNotNull(original.getKey(initial, STORE_PASSWORD.toCharArray()))
            assertEquals(algorithm.name, key.algorithm)
            // The all-NULL row records a defect. The desktop client cannot recover an initial AES key written by BC.
            val expected = if (algorithm == RSA) Reads(NULL, KEY, NULL) else Reads(NULL, NULL, NULL)
            assertClientReads(reopen(file), initial, expected, key.encoded)

            val added = if (algorithm == RSA) AES else RSA
            val alias = added.name.lowercase()
            assertTrue(client.addKeystoreKey(file, alias, ENTRY_PASSWORD, added).getOrThrow())
            val extended = reopen(file)
            assertClientReads(extended, initial, expected, key.encoded)
            val addedKey = sun.matchingProvider {
                assertNotNull(extended.getKey(alias, ENTRY_PASSWORD.toCharArray()))
            }
            assertEquals(added.name, addedKey.algorithm)
            assertClientReads(extended, alias, Reads(KEY, NULL, NULL), addedKey.encoded)
        }
    }

    @Test
    fun desktopReopensSharedFixtures() = inTempDirectory { root ->
        for (fixture in Pkcs12Fixtures.stores) {
            val bytes = Base64.decode(fixture.encoded)
            val file = File(root, "${fixture.name}.pfx").apply { writeBytes(bytes) }
            val store = reopen(Keystore(root.absolutePath, file.name, STORE_PASSWORD))
            assertEquals(fixture.aliases, store.aliases().toList().toSet(), fixture.name)
            val bcStore = if (fixture.loadsWithBc) {
                bc.load(bytes).also {
                    assertEquals(fixture.aliases, it.aliases().toList().toSet(), fixture.name)
                }
            } else {
                assertFailsWith<IOException>(fixture.name) { bc.load(bytes) }
                null
            }
            for (alias in fixture.aliases) {
                val label = "${fixture.name} $alias"
                val expected = when {
                    fixture == Pkcs12Fixtures.sunMixed -> Reads(KEY, NULL, NULL)
                    fixture.entryPassword == STORE_PASSWORD -> Reads(KEY, KEY, NULL)
                    alias == "rsa" -> Reads(NULL, KEY, NULL)
                    else -> Reads(NULL, NULL, NULL)
                }
                val verify: (Key) -> Unit = { key ->
                    val digest = MessageDigest.getInstance("SHA-256").digest(key.encoded)
                    assertEquals(Pkcs12Fixtures.keyHashes.getValue(alias), Base64.encode(digest), label)
                }
                val clientReads = reads(fixture.entryPassword, { client.unwrapKey(store, alias, it) }, verify)
                assertEquals(expected, clientReads, "$label via client")
                if (bcStore != null) {
                    val bcReads = reads(fixture.entryPassword, { bcStore.getKey(alias, it) }, verify)
                    assertEquals(Reads(KEY, KEY, KEY), bcReads, "$label via BC")
                }
            }
        }
    }

    @Test
    fun bothReadersRejectTamperingAndKeyComparisonDetectsChangedBytes() {
        for (fixture in Pkcs12Fixtures.stores) {
            val bytes = Base64.decode(fixture.encoded)
            val altered = Pkcs12Fixtures.tampered(bytes)
            for (reader in listOf(sun, bc)) {
                reader.matchingProvider {
                    val failure = assertFailsWith<IOException> { load(altered) }
                    val reason = if (reader == sun) "integrity" else "mac"
                    val message = failure.message.orEmpty()
                    assertTrue(message.contains(reason, ignoreCase = true), "${fixture.name} $failure")
                }
            }
            sun.matchingProvider {
                val password = if (fixture == Pkcs12Fixtures.bcMixed) STORE_PASSWORD else fixture.entryPassword
                val key = assertNotNull(load(bytes).getKey(fixture.aliases.first(), password.toCharArray()))
                val wrong = key.encoded.copyOf()
                wrong[0] = (wrong[0].toInt() xor 1).toByte()
                assertFailsWith<AssertionError> { assertKeyBytes(wrong, key) }
            }
        }
    }

    private fun assertKeyBytes(expected: ByteArray, actual: Key) {
        assertContentEquals(expected, actual.encoded)
    }

    private fun reopen(file: Keystore): KeyStore {
        val store = client.getKeyStoreInfo(file).getOrThrow()
        assertEquals("SUN", store.provider.name)
        assertFailsWith<IOException> {
            client.getKeyStoreInfo(file.copy(password = WRONG_PASSWORD)).getOrThrow()
        }
        return store
    }

    private fun assertClientReads(store: KeyStore, alias: String, expected: Reads, bytes: ByteArray) {
        assertTrue(store.containsAlias(alias))
        val actual = reads(ENTRY_PASSWORD, { client.unwrapKey(store, alias, it) }) { assertKeyBytes(bytes, it) }
        assertEquals(expected, actual, alias)
    }

    private fun reads(password: String, getKey: (CharArray) -> Key?, verify: (Key) -> Unit): Reads {
        fun read(candidate: String): Pkcs12Lookup {
            val key = try {
                getKey(candidate.toCharArray())
            } catch (_: UnrecoverableKeyException) {
                return REJECTED
            } ?: return NULL
            verify(key)
            return KEY
        }
        return Reads(read(password), read(STORE_PASSWORD), read(WRONG_PASSWORD))
    }

    // SUN resolves its PBE ciphers at use time, so keep BC demoted through getKey and store as the client does.
    private fun <T> Provider.matchingProvider(block: Provider.() -> T): T =
        if (this == sun) BouncyCastleRegistry.demoted { block() } else block()

    private fun Provider.load(bytes: ByteArray): KeyStore =
        KeyStore.getInstance("PKCS12", this).apply { load(bytes.inputStream(), STORE_PASSWORD.toCharArray()) }

    private fun inTempDirectory(block: (File) -> Unit) {
        val root = Files.createTempDirectory("pkcs12-providers").toFile()
        try {
            block(root)
        } finally {
            root.deleteRecursively()
        }
    }
}
