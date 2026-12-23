package ai.passman.repo.keystore

import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm.AES
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm.RSA
import ai.passman.keystore.JvmKeyStoreClient
import ai.passman.keystore.model.Keystore
import ai.passman.repo.keystore.Pkcs12Fixtures.ENTRY_PASSWORD
import ai.passman.repo.keystore.Pkcs12Fixtures.Fixture
import ai.passman.repo.keystore.Pkcs12Fixtures.STORE_PASSWORD
import ai.passman.repo.keystore.Pkcs12Fixtures.WRONG_PASSWORD
import android.content.Context
import android.util.Log
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.Key
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Provider
import java.security.Security
import kotlin.io.encoding.Base64
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Not run on a device yet. Platform providers are logged because they vary across devices.
 * These tests do not cover a store written on Android and reopened on desktop.
 */
@RunWith(AndroidJUnit4::class)
class AndroidPkcs12ProviderCharacterizationTest {
    private val tag = "PassmanPkcs12"

    @Test
    fun desktopFixturesThroughAndroidProvidersAndClient() = inTempDirectory { root ->
        for (provider in platformProviders) {
            for (fixture in Pkcs12Fixtures.stores) {
                observePlatform(provider, fixture)
            }
        }

        val client = JvmKeyStoreClient()
        for (fixture in Pkcs12Fixtures.stores) {
            assertBcReads(
                fixture,
                "app BC",
                open = { load(BouncyCastleRegistry.provider, it) },
                getKey = KeyStore::getKey,
            )

            val file = File(root, "${fixture.name}.pfx")
            val info = Keystore(root.absolutePath, file.name, STORE_PASSWORD)
            assertBcReads(
                fixture,
                "client",
                open = { bytes ->
                    // A failed write must not pass for a rejected store.
                    check(runCatching { file.writeBytes(bytes) }.isSuccess)
                    client.getKeyStoreInfo(info).getOrThrow()
                },
                getKey = client::unwrapKey,
            )
        }
    }

    @Test
    fun initialKeysReopenOnSameDevice() = inTempDirectory { root ->
        val client = JvmKeyStoreClient()
        for (algorithm in listOf(RSA, AES)) {
            val alias = algorithm.name.lowercase()
            val info = client.createKeyStore(
                KeyStoreType.PKCS12, File(root, "stores").absolutePath, "$alias.pfx", STORE_PASSWORD,
                KeystoreKey(alias, ENTRY_PASSWORD, algorithm),
            ).getOrThrow()
            val original = load(BouncyCastleRegistry.provider, File(info.path, info.name).readBytes())
            val expected = assertNotNull(original.getKey(alias, ENTRY_PASSWORD.toCharArray())?.encoded)
            val reopened = client.getKeyStoreInfo(info).getOrThrow()
            val recovered = assertNotNull(client.unwrapKey(reopened, alias, ENTRY_PASSWORD.toCharArray()))
            assertEquals(algorithm.name, recovered.algorithm)
            assertContentEquals(expected, recovered.encoded)
            assertFailsWith<IOException> {
                client.getKeyStoreInfo(info.copy(password = WRONG_PASSWORD)).getOrThrow()
            }
        }
    }

    private fun assertBcReads(
        fixture: Fixture,
        reader: String,
        open: (ByteArray) -> KeyStore,
        getKey: (KeyStore, String, CharArray) -> Key?,
    ) {
        val label = "${fixture.name} via $reader"
        val bytes = Base64.decode(fixture.encoded)
        if (!fixture.loadsWithBc) {
            assertFailsWith<IOException>(label) { open(bytes) }
            return
        }
        val store = open(bytes)
        assertEquals(fixture.aliases, store.aliases().toList().toSet(), label)
        val passwords = mapOf(
            "entry" to fixture.entryPassword,
            "store" to STORE_PASSWORD,
            "wrong" to WRONG_PASSWORD,
        )
        for (alias in fixture.aliases) {
            for ((kind, password) in passwords) {
                val attempt = "$label $alias with $kind password"
                val key = assertNotNull(getKey(store, alias, password.toCharArray()), attempt)
                assertEquals(Pkcs12Fixtures.keyHashes.getValue(alias), keyHash(key), attempt)
            }
        }
        assertNull(getKey(store, "absent", ENTRY_PASSWORD.toCharArray()), label)
        assertFailsWith<IOException>(label) { open(Pkcs12Fixtures.tampered(bytes)) }
    }

    private fun observePlatform(provider: Provider, fixture: Fixture) {
        val label = "${fixture.name} via ${provider.javaClass.name}"
        val bytes = Base64.decode(fixture.encoded)
        val store = catchingCancellable { load(provider, bytes) }.getOrElse { failure ->
            if (failure !is Exception) throw failure
            Log.i(tag, "$label load rejected (${failure.javaClass.simpleName})")
            return
        }
        Log.i(tag, "$label loaded with aliases ${store.aliases().toList()}")
        for (alias in fixture.aliases) {
            fun read(password: String): String {
                val key = catchingCancellable { store.getKey(alias, password.toCharArray()) }.getOrElse { failure ->
                    if (failure !is Exception) throw failure
                    return "rejected (${failure.javaClass.simpleName})"
                } ?: return "null"
                val hash = keyHash(key) ?: return "key without encoding"
                return if (hash == Pkcs12Fixtures.keyHashes.getValue(alias)) "original bytes" else "different bytes"
            }
            Log.i(
                tag,
                "$label $alias present=${store.containsAlias(alias)} entry=${read(fixture.entryPassword)} " +
                    "store=${read(STORE_PASSWORD)} wrong=${read(WRONG_PASSWORD)}",
            )
        }
    }

    private fun keyHash(key: Key): String? =
        key.encoded?.let { Base64.encode(MessageDigest.getInstance("SHA-256").digest(it)) }

    private fun load(provider: Provider, bytes: ByteArray): KeyStore =
        KeyStore.getInstance("PKCS12", provider).apply { load(bytes.inputStream(), STORE_PASSWORD.toCharArray()) }

    private fun inTempDirectory(block: (File) -> Unit) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val root = Files.createTempDirectory(context.cacheDir.toPath(), "pkcs12-").toFile()
        try {
            block(root)
        } finally {
            root.deleteRecursively()
        }
    }

    private companion object {
        // Capture Android's bundled BC before either test constructs a client and replaces it.
        val platformProviders = Security.getProviders().filter {
            it.javaClass != BouncyCastleRegistry.provider.javaClass && it.getService("KeyStore", "PKCS12") != null
        }
    }
}
