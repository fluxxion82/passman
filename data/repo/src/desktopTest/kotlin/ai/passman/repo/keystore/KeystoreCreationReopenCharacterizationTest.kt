package ai.passman.repo.keystore

import ai.passman.cache.KeyCacheManager
import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.domain.base.DefaultContextFacade
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.keystore.CreateKeyStore.CreateRequest
import ai.passman.domain.keystore.exception.KeystoreFailure
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm.AES
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm.RSA
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.keystore.JvmKeyStoreClient
import ai.passman.keystore.KeyService
import ai.passman.platform.transfer.KeystoreTransferService
import ai.passman.repo.Platform
import ai.passman.repo.di.KEYSTORE_CACHE
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import ai.passman.repo.keystore.Pkcs12Fixtures.ENTRY_PASSWORD
import ai.passman.repo.keystore.Pkcs12Fixtures.STORE_PASSWORD
import ai.passman.repo.keystore.Pkcs12Fixtures.WRONG_PASSWORD
import ai.passman.repo.repositories.LocalKeystoreRepository
import java.io.File
import java.nio.file.Files
import java.security.Key
import java.security.KeyStore
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.dsl.module
import org.koin.dsl.onClose

// Desktop/JVM only. This table records alias listing and key recovery after creation without endorsing the defects.
class KeystoreCreationReopenCharacterizationTest {
    private companion object {
        // A wiped key still serves as a binding marker because these tests never use it for vault work.
        val sessionMarker = PasswordVaultCipher().createSession("reopen-test").sessionKey
    }

    private lateinit var root: File
    private lateinit var cache: KeyCacheManager
    private val client = JvmKeyStoreClient()
    private val plaintext = "reopen test"
    private val unicodeStore = "café-store"
    private val unicodeEntry = "café-entry"
    private val allPasswords = setOf("entry", "store", "empty", "wrong")

    private val requests = listOf(RSA, AES).flatMap { algorithm ->
        fun request(label: String, entry: String, store: String = STORE_PASSWORD) = CreateRequest(
            "${algorithm.name.lowercase()}-$label", store, algorithm, "main", entry, KeyStoreType.PKCS12,
        )
        listOf(
            request("same", STORE_PASSWORD),
            request("different", ENTRY_PASSWORD),
            request("empty-entry", ""),
            request("empty-store", ENTRY_PASSWORD, ""),
            request("unicode-store", ENTRY_PASSWORD, unicodeStore),
            request("unicode-entry", unicodeEntry),
        )
    }

    private data class Row(
        val created: Boolean,
        val opens: Boolean = false,
        val rejectsWrong: Boolean = false,
        val algorithm: KeystoreKeyAlgorithm? = null,
        val actions: Set<CryptAction>? = null,
        val recovered: Set<String> = emptySet(),
        val bcRecovered: Boolean = false,
        val text: Outcome<String>? = null,
    )

    private val rsa = Row(
        created = true,
        opens = true,
        rejectsWrong = true,
        algorithm = RSA,
        actions = setOf(
            CryptAction.ENCRYPT, CryptAction.DECRYPT, CryptAction.SIGN, CryptAction.VERIFY,
            CryptAction.ENCRYPT_AND_SIGN, CryptAction.DECRYPT_AND_VERIFY,
        ),
        recovered = setOf("store"),
        bcRecovered = true,
        text = Outcome.Success(plaintext),
    )
    private val aes = Row(
        created = true,
        opens = true,
        rejectsWrong = true,
        algorithm = AES,
        actions = setOf(CryptAction.ENCRYPT, CryptAction.DECRYPT),
        recovered = emptySet(),
        bcRecovered = true,
        text = Outcome.Error("Incorrect key password for 'main'", KeystoreFailure.KeyNotFound),
    )
    private val expected = mapOf(
        "rsa-same" to rsa.copy(recovered = setOf("entry", "store")),
        "rsa-different" to rsa,
        "rsa-empty-entry" to rsa,
        "rsa-empty-store" to rsa.copy(recovered = setOf("store", "empty")),
        "rsa-unicode-store" to rsa.copy(recovered = allPasswords),
        "rsa-unicode-entry" to rsa,
        "aes-same" to aes,
        "aes-different" to aes,
        "aes-empty-entry" to aes,
        "aes-empty-store" to aes,
        "aes-unicode-store" to aes.copy(recovered = allPasswords, text = Outcome.Success(plaintext)),
        "aes-unicode-entry" to aes,
    )

    @Test
    fun initialKeysAfterReopen() = runBlocking {
        val actual = requests.associate { it.keystoreName to observe(it) }
        assertTable(actual)
    }

    private suspend fun observe(request: CreateRequest): Row {
        val created = repository().createKeyStore(request)
        if (created !is Outcome.Success) return Row(created = false)
        val (path, name) = created.value
        val alias = request.keyAlias
        val original = catchingCancellable {
            val bc = KeyStore.getInstance("PKCS12", BouncyCastleRegistry.provider)
            File(path, name).inputStream().use { bc.load(it, request.keystorePassword.toCharArray()) }
            bc.getKey(alias, request.aliasPassword.toCharArray())
                ?.takeIf { it.algorithm == request.keyAlgorithm.name }?.encoded
        }.getOrNull()
        val repo = repository()
        if (repo.loadKeystore(path, name) !is KeystoreLookup.Found) {
            return Row(created = true, bcRecovered = original != null)
        }
        val rejectsWrong = repo.getAliases(path, name, WRONG_PASSWORD) is Outcome.Error
        val aliases = repo.getAliases(path, name, request.keystorePassword)
        if (aliases !is Outcome.Success) {
            return Row(created = true, rejectsWrong = rejectsWrong, bcRecovered = original != null)
        }
        val listed = aliases.value.singleOrNull { it.keyAlias == alias }
        val recovered = recoveredPasswords(request, alias, original)
        val password = recovered.values.firstOrNull() ?: request.aliasPassword
        return Row(
            created = true,
            opens = listed != null,
            rejectsWrong = rejectsWrong,
            algorithm = listed?.keyAlgorithm,
            actions = repo.getKeystoreKey(path, name, alias)?.supportedActions,
            recovered = recovered.keys,
            bcRecovered = original != null,
            text = repo.roundTrip(path, name, alias, password),
        )
    }

    @Test
    fun addedKeysAfterReopen() = runBlocking {
        for ((password, inputs) in requests.groupBy { it.keystorePassword }) {
            val path = File(root, "keystore/alice").absolutePath
            val name = when (password) {
                "" -> "empty.pfx"
                unicodeStore -> "unicode.pfx"
                else -> "normal.pfx"
            }
            client.createKeyStore(KeyStoreType.PKCS12, path, name, password).getOrThrow()
            for (input in inputs) {
                val alias = input.keystoreName
                val entry = input.aliasPassword
                val added = repository().updateKeystore(path, name, password, alias, entry, input.keyAlgorithm)
                val repo = repository()
                assertIs<KeystoreLookup.Found>(repo.loadKeystore(path, name), alias)
                assertIs<Outcome.Success<*>>(repo.getAliases(path, name, password), alias)
                val key = repo.getKeystoreKey(path, name, alias)
                if (entry == unicodeEntry) {
                    val error = assertIs<Outcome.Error>(added, alias)
                    assertEquals(KeystoreFailure.KeyGenerationFailure, error.cause, alias)
                    assertNull(key, alias)
                    continue
                }
                assertEquals(Outcome.Success(Unit), added, alias)
                assertEquals(input.keyAlgorithm, assertNotNull(key, alias).keyAlgorithm, alias)
                val original = BouncyCastleRegistry.demoted {
                    assertNotNull(cache.keyStore?.getKey(alias, entry.toCharArray())?.encoded, alias)
                }
                val expectedPasswords = when {
                    password == unicodeStore -> allPasswords
                    entry == password -> setOf("entry", "store")
                    entry.isEmpty() -> setOf("entry", "empty")
                    else -> setOf("entry")
                }
                assertEquals(expectedPasswords, recoveredPasswords(input, alias, original).keys, alias)
                assertEquals(Outcome.Success(plaintext), repo.roundTrip(path, name, alias, entry), alias)
            }
        }
    }

    private fun recoveredPasswords(input: CreateRequest, alias: String, original: ByteArray?): Map<String, String> {
        val store = assertNotNull(cache.keyStore, input.keystoreName)
        return mapOf(
            "entry" to input.aliasPassword, "store" to input.keystorePassword,
            "empty" to "", "wrong" to WRONG_PASSWORD,
        ).filterValues { password ->
            val key = client.unwrapKey(store, alias, password.toCharArray()) ?: return@filterValues false
            assertSameKey(original, key, input.keystoreName)
            true
        }
    }

    private fun assertSameKey(expected: ByteArray?, actual: Key, row: String) {
        assertTrue(assertNotNull(expected, row).contentEquals(actual.encoded), "$row returned a different key")
    }

    private suspend fun LocalKeystoreRepository.roundTrip(
        path: String, name: String, alias: String, password: String,
    ): Outcome<String> = when (val result = encryptText(path, name, alias, password, "salt", plaintext)) {
        is Outcome.Error -> result
        is Outcome.Success -> decryptText(path, name, alias, password, "salt", result.value.ciphertextOrPath)
    }

    private fun assertTable(actual: Map<String, Row>) {
        assertEquals(expected, actual, actual.entries.joinToString("\n") { (name, row) -> "$name $row" })
    }

    @Test
    fun keyComparisonRejectsOneBitChange() {
        val original = KeyService.createAESKey()
        val changed = original.encoded.copyOf()
        changed[0] = (changed[0].toInt() xor 1).toByte()
        assertFailsWith<AssertionError> { assertSameKey(changed, original, "changed") }
    }

    @Test
    fun tableComparisonRejectsOneWrongCell() {
        val changed = expected + ("aes-different" to aes.copy(recovered = setOf("entry")))
        assertFailsWith<AssertionError> { assertTable(changed) }
    }

    @BeforeTest
    fun setUp() {
        root = Files.createTempDirectory("keystore-reopen").toFile()
        val koin = startKoin {
            modules(
                module {
                    scope(named("sessionScope")) {
                        scoped(named(VAULT_SESSION_HANDLE)) { VaultSession() } onClose { it?.destroy() }
                    }
                    scope(named("keystoreCacheScope")) {
                        scoped(named(KEYSTORE_CACHE)) { KeyCacheManager().also { cache = it } }
                    }
                },
            )
        }.koin
        val sessionId = runBlocking { FakePreferences.getSessionId() }
        koin.createScope("session-$sessionId", named("sessionScope"))
            .get<VaultSession>(named(VAULT_SESSION_HANDLE))
            .bind(sessionMarker)
    }

    @AfterTest
    fun tearDown() {
        stopKoin()
        root.deleteRecursively()
    }

    private fun repository() = LocalKeystoreRepository(
        platform = object : Platform() {
            override fun getLocalPath(): String = root.absolutePath
        },
        userPreferences = FakePreferences,
        keyStoreClient = client,
        coroutinesContextFacade = DefaultContextFacade(),
        keystoreTransferService = FakeTransferService,
    )

    private object FakePreferences : UserPreferences {
        override suspend fun getUser() = AppUser.LoggedIn("alice", Password("password", "salt"))
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId() = "keystore-reopen"
        override suspend fun clear() = Unit
    }

    private object FakeTransferService : KeystoreTransferService {
        override suspend fun transferKeystoreBundle(
            decryptedBundleBytes: ByteArray,
            fileName: String,
            device: TrustedDevice,
            port: Int,
        ): Outcome<Unit> = error("Unexpected transfer")

        override suspend fun pullKeystoreBundle(device: TrustedDevice, port: Int): Outcome<ByteArray> =
            error("Unexpected transfer")
    }
}
