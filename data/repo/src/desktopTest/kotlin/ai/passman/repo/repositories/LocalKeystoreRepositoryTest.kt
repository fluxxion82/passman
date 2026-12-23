package ai.passman.repo.repositories

import ai.passman.cache.KeyCacheManager
import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.crypto.model.EncryptedData
import ai.passman.keystore.EncryptedBytes
import ai.passman.keystore.JvmKeyStoreClient
import ai.passman.keystore.KeystoreClient
import ai.passman.keystore.model.Keystore
import ai.passman.platform.transfer.KeystoreTransferService
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.repo.Platform
import ai.passman.repo.di.KEYSTORE_CACHE
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.DefaultContextFacade
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.keystore.DecryptAndVerifyFile
import ai.passman.domain.keystore.EncryptAndSignFile
import ai.passman.domain.keystore.exception.KeystoreFailure
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.keystore.model.SignedEncryptedFile
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import java.io.File
import java.math.BigInteger
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
import java.security.Key
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SignatureException
import java.util.Base64
import java.util.Date
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.PKCS12PfxPdu
import org.bouncycastle.pkcs.PKCS12PfxPduBuilder
import org.bouncycastle.pkcs.PKCS12SafeBagFactory
import org.bouncycastle.pkcs.jcajce.JcePKCS12MacCalculatorBuilder
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.core.scope.Scope
import org.koin.dsl.module
import org.koin.dsl.onClose
import org.koin.mp.KoinPlatform

class LocalKeystoreRepositoryTest {
    private companion object {
        // The repository only checks for a binding. Once wiped, this marker cannot do vault work.
        val sessionMarker = PasswordVaultCipher().createSession("repository-test").sessionKey
    }

    private lateinit var localDir: File
    private lateinit var keystoreDir: File
    private lateinit var repository: LocalKeystoreRepository
    private val keyCaches = mutableListOf<KeyCacheManager>()
    private val preferences = FakePreferences()
    private lateinit var sessionScope: Scope

    private val keystoreName = "test.pfx"
    private val keystorePassword = "keystore-password"
    private val rsaAlias = "rsa-key"
    private val rsaPassword = keystorePassword
    private val aesAlias = "aes-key"
    private val aesPassword = "aes-password"

    private class FakePlatform(private val localPath: File) : Platform() {
        override fun getLocalPath(): String = localPath.absolutePath
    }

    private class FakePreferences(private val userName: String = "alice") : UserPreferences {
        private var sessionId = "keystore-repository-test"

        override suspend fun getUser(): AppUser = AppUser.LoggedIn(userName, Password("password", "salt"))
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId(): String = sessionId
        override suspend fun clear() {
            sessionId = UUID.randomUUID().toString()
        }
    }

    private class FakeTransferService : KeystoreTransferService {
        override suspend fun transferKeystoreBundle(
            decryptedBundleBytes: ByteArray,
            fileName: String,
            device: TrustedDevice,
            port: Int,
        ): Outcome<Unit> = Outcome.Success(Unit)

        override suspend fun pullKeystoreBundle(device: TrustedDevice, port: Int): Outcome<ByteArray> =
            Outcome.Success(ByteArray(0))
    }

    @BeforeTest
    fun setUp() {
        localDir = Files.createTempDirectory("local-keystore-repository-test").toFile()
        keystoreDir = File(localDir, "keystore/alice").apply { mkdirs() }
        val client = JvmKeyStoreClient()
        val keystore = client.createKeyStore(
            KeyStoreType.PKCS12,
            keystoreDir.absolutePath,
            keystoreName,
            keystorePassword,
        ).getOrThrow()
        check(client.addKeystoreKey(keystore, rsaAlias, rsaPassword, KeystoreKeyAlgorithm.RSA).getOrThrow())
        check(client.addKeystoreKey(keystore, aesAlias, aesPassword, KeystoreKeyAlgorithm.AES).getOrThrow())

        startKoin {
            modules(
                module {
                    scope(named("sessionScope")) {
                        scoped(named(VAULT_SESSION_HANDLE)) { VaultSession() } onClose { it?.destroy() }
                    }
                    scope(named("keystoreCacheScope")) {
                        scoped(named(KEYSTORE_CACHE)) { KeyCacheManager().also { keyCaches.add(it) } }
                    }
                },
            )
        }
        runBlocking { startSession() }
        repository = repositoryWith(client)
    }

    private suspend fun openSessionScope() = KoinPlatform.getKoin()
        .getOrCreateScope("session-${preferences.getSessionId()}", named("sessionScope"))

    private suspend fun startSession() {
        sessionScope = openSessionScope()
        sessionScope.get<VaultSession>(named(VAULT_SESSION_HANDLE)).bind(sessionMarker)
    }

    private suspend fun endSession() {
        sessionScope.close()
        preferences.clear()
        repository.clearKeyStore()
    }

    private fun repositoryWith(
        client: KeystoreClient,
        userPreferences: UserPreferences = preferences,
        contexts: CoroutinesContextFacade = DefaultContextFacade(),
    ) = LocalKeystoreRepository(
        platform = FakePlatform(localDir),
        userPreferences = userPreferences,
        keyStoreClient = client,
        coroutinesContextFacade = contexts,
        keystoreTransferService = FakeTransferService(),
    )

    @AfterTest
    fun tearDown() {
        stopKoin()
        localDir.deleteRecursively()
    }

    @Test
    fun decryptText_rejectsWrongKeyPasswordAfterAliasListing() = runBlocking {
        loadAliases()
        val encrypted = encryptRsa("plain text")

        val result = repository.decryptText(
            keystoreDir.absolutePath, keystoreName, rsaAlias, "wrong-password", "salt", encrypted,
        )

        assertIncorrectKeyPassword(rsaAlias, result)
    }

    @Test
    fun updateKeystore_addsTheKeyAlgorithmTheCallerAskedFor() = runBlocking {
        loadAliases()
        // The chosen algorithm used to be accepted and then thrown away: every key added to an
        // existing keystore came out RSA. Read it back rather than trusting the return value —
        // "no error" was always true here, even when the wrong key type was written.
        repository.updateKeystore(
            keystorePath = keystoreDir.absolutePath,
            keystoreName = keystoreName,
            keystorePassword = keystorePassword,
            newKeyAlias = "added-aes",
            newKeyPassword = "added-password",
            newKeyAlgo = KeystoreKeyAlgorithm.AES,
        )

        assertStoreUnloaded()
        assertIs<Outcome.Success<*>>(repository.getAliases(keystoreDir.absolutePath, keystoreName, keystorePassword))

        val added = loadedKey("added-aes")
        assertEquals(KeystoreKeyAlgorithm.AES, added.keyAlgorithm)
    }

    @Test
    fun updateKeystore_stillAddsAnRsaKeyWhenThatIsWhatWasAsked() = runBlocking {
        repository.updateKeystore(
            keystorePath = keystoreDir.absolutePath,
            keystoreName = keystoreName,
            keystorePassword = keystorePassword,
            newKeyAlias = "added-rsa",
            newKeyPassword = "added-password",
            newKeyAlgo = KeystoreKeyAlgorithm.RSA,
        )

        loadAliases()

        val added = loadedKey("added-rsa")
        assertEquals(KeystoreKeyAlgorithm.RSA, added.keyAlgorithm)
    }

    @Test
    fun updateKeystore_rejectsWrongStorePassword() = runBlocking {
        val file = File(keystoreDir, keystoreName)
        val before = file.readBytes()

        val result = addRsaKey("new-key", storePassword = "wrong-password")

        val error = assertIs<Outcome.Error>(result)
        assertEquals(KeystoreFailure.KeyGenerationFailure, error.cause)
        assertEquals("Could not update the keystore. Check the password and file permissions.", error.message)
        assertContentEquals(before, file.readBytes())
    }

    @Test
    fun updateKeystore_rejectsDeletedStore() = runBlocking {
        val file = File(keystoreDir, keystoreName)
        assertTrue(file.delete())

        val result = addRsaKey("new-key")

        val error = assertIs<Outcome.Error>(result)
        assertEquals(KeystoreFailure.KeyGenerationFailure, error.cause)
        assertEquals("Could not open the keystore file. Check that it still exists.", error.message)
        assertFalse(file.exists())
    }

    @Test
    fun updateKeystore_rejectsExistingAliasAndPreservesRsaKey() = runBlocking {
        loadAliases()
        val encrypted = encryptRsa("before the update")
        val file = File(keystoreDir, keystoreName)
        val before = file.readBytes()

        val result = addRsaKey(rsaAlias)

        val error = assertIs<Outcome.Error>(result)
        assertEquals(KeystoreFailure.AliasAlreadyExists, error.cause)
        assertEquals("A key named \"$rsaAlias\" already exists in this keystore.", error.message)
        assertContentEquals(before, file.readBytes())
        // Reload so the cached key cannot hide a replacement on disk.
        loadAliases()
        val decrypted = repository.decryptText(
            keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt", encrypted,
        )
        assertEquals("before the update", assertIs<Outcome.Success<String>>(decrypted).value)
    }

    @Test
    fun updateKeystore_rejectsSuccessWithFalse() = runBlocking {
        stubAddKeyResult(Result.success(false))

        val error = assertIs<Outcome.Error>(addRsaKey("new-key"))

        assertEquals(KeystoreFailure.KeyGenerationFailure, error.cause)
        assertEquals("Error adding key", error.message)
    }

    @Test
    fun updateKeystore_rethrowsCancellationFromFailedResult() = runBlocking<Unit> {
        stubAddKeyResult(Result.failure(CancellationException("cancelled")))

        assertFailsWith<CancellationException> { addRsaKey("new-key") }
    }

    private fun stubAddKeyResult(result: Result<Boolean>) {
        val client = object : KeystoreClient by JvmKeyStoreClient() {
            override fun addKeystoreKey(
                keystore: Keystore,
                keyAlias: String,
                keyPassword: String,
                algorithm: KeystoreKeyAlgorithm,
            ): Result<Boolean> = result
        }
        repository = repositoryWith(client)
    }

    private suspend fun addRsaKey(alias: String, storePassword: String = keystorePassword) =
        repository.updateKeystore(
            keystorePath = keystoreDir.absolutePath,
            keystoreName = keystoreName,
            keystorePassword = storePassword,
            newKeyAlias = alias,
            newKeyPassword = rsaPassword,
            newKeyAlgo = KeystoreKeyAlgorithm.RSA,
        )

    private fun createRequest(name: String, alias: String = "main") =
        ai.passman.domain.keystore.CreateKeyStore.CreateRequest(
            keystoreName = name,
            keystorePassword = "fresh-password",
            keyAlgorithm = KeystoreKeyAlgorithm.RSA,
            keyAlias = alias,
            aliasPassword = "fresh-password",
            keystoreType = KeyStoreType.PKCS12,
        )

    /**
     * #6. Creating `work.pfx` twice used to replace the first silently, destroying the only copy of
     * whatever keys it held. Import never had this problem - it preserves what it displaces - so the
     * refusal is create-only.
     */
    @Test
    fun createKeyStore_refusesANameThatAlreadyExists() = runBlocking {
        assertIs<Outcome.Success<*>>(repository.createKeyStore(createRequest("work", alias = "first")))

        val second = repository.createKeyStore(createRequest("work", alias = "second"))

        assertIs<Outcome.Error>(second)
        // The point of the refusal: the first keystore is still there and still holds its own key.
        val aliases = JvmKeyStoreClient()
            .getKeyStoreInfo(Keystore(keystoreDir.absolutePath, "work.pfx", "fresh-password"))
            .getOrThrow()
            .aliases()
            .toList()
        assertTrue(aliases.contains("first"), "the original keystore must survive")
        assertFalse(aliases.contains("second"), "the refused create must not have landed")
    }

    /** The repository appends `.pfx`, so these are the same keystore and the second is refused. */
    @Test
    fun createKeyStore_treatsTheSuffixedAndUnsuffixedNameAsOne() = runBlocking<Unit> {
        assertIs<Outcome.Success<*>>(repository.createKeyStore(createRequest("work")))

        assertIs<Outcome.Error>(repository.createKeyStore(createRequest("work.pfx")))
    }

    /**
     * A create that failed before this task could leave an empty `.pfx`. Refusing on `exists()`
     * alone would then squat that name forever with no way back through the UI.
     */
    @Test
    fun createKeyStore_ignoresAZeroByteHusk() = runBlocking<Unit> {
        File(keystoreDir, "work.pfx").createNewFile()

        assertIs<Outcome.Success<*>>(repository.createKeyStore(createRequest("work")))
    }

    /**
     * The early refusal exists to skip an RSA keygen the user will never see. Asserted by counting
     * client calls rather than by timing - this fixture uses a real client, so a spy has to wrap it.
     */
    @Test
    fun createKeyStore_refusesBeforeGeneratingAKey() = runBlocking {
        val client = JvmKeyStoreClient()
        var creates = 0
        val counting = object : KeystoreClient by client {
            override fun createKeyStore(
                keystoreType: KeyStoreType,
                keystorePath: String,
                keystoreName: String,
                keystorePassword: String,
                initialKey: ai.passman.domain.keystore.model.KeystoreKey?,
            ): Result<Keystore> {
                creates++
                return client.createKeyStore(keystoreType, keystorePath, keystoreName, keystorePassword, initialKey)
            }
        }
        val spied = LocalKeystoreRepository(
            platform = FakePlatform(localDir),
            userPreferences = FakePreferences(),
            keyStoreClient = counting,
            coroutinesContextFacade = DefaultContextFacade(),
            keystoreTransferService = FakeTransferService(),
        )
        assertIs<Outcome.Success<*>>(spied.createKeyStore(createRequest("work")))

        assertIs<Outcome.Error>(spied.createKeyStore(createRequest("work")))

        assertEquals(1, creates, "the second create must not reach the client at all")
    }

    @Test
    fun createKeyStore_returnsTheOnDiskNameAndASingleSeparatorPath() = runBlocking {
        val outcome = repository.createKeyStore(
            ai.passman.domain.keystore.CreateKeyStore.CreateRequest(
                keystoreName = "fresh",
                keystorePassword = "fresh-password",
                keyAlgorithm = KeystoreKeyAlgorithm.RSA,
                keyAlias = "main",
                aliasPassword = "fresh-password",
                keystoreType = KeyStoreType.PKCS12,
            ),
        )

        val info = assertIs<Outcome.Success<ai.passman.domain.keystore.model.KeyStoreInfo>>(outcome).value
        // The name carries the extension (getAllKeystores lists file names WITH it) and the path
        // has no double separator (keystoreDir already ends in one).
        assertEquals("fresh.pfx", info.name)
        assertTrue(
            !info.path.contains("${File.separator}${File.separator}"),
            "path must not contain a doubled separator: ${info.path}",
        )
        assertTrue(File(info.path, info.name).isFile, "the reported path+name must locate the file")
        assertTrue(
            repository.getAllKeystores().any { it.name == info.name && it.path == info.path },
            "createKeyStore and getAllKeystores must agree on name and path",
        )
    }

    /**
     * A displaced keystore never appears in the keystore list.
     *
     * Free by construction — the conflict store is a *sibling* of the artifact directory and
     * `getAllKeystores` enumerates only the artifact directory — but "free by construction" is a
     * claim about code that can be edited, and this was the half of the plan's obligation 5 that had
     * no assertion behind it. (The PGP half has had one since the recovery layer landed.)
     *
     * It would catch a real mistake rather than an imaginary one: a preserved copy's filename is
     * `<digest><sep><escaped path>`, so a copy of `work.pfx` still *ends* in `.pfx` and would pass the
     * extension filter the listing uses. Widen the listing to the parent directory and this fires.
     *
     * The copy is made by the production displacement path, not planted by hand, so the fixture
     * cannot drift from what a real displacement produces.
     */
    @Test
    fun getAllKeystores_neverListsAVersionSyncDisplaced() = runBlocking {
        val displaced = ByteArray(64) { 0x4C }
        File(keystoreDir, "work.pfx").writeBytes(displaced)

        val preserved = DirectoryBundler.preserveBeforeOverwriting(keystoreDir, "work.pfx")
        assertNotNull(preserved, "precondition: the displacement must actually have preserved something")
        assertTrue(
            preserved.name.endsWith(".pfx"),
            "precondition: the copy keeps a .pfx extension, so the listing's filter would accept it",
        )

        val listed = repository.getAllKeystores().map { it.name }

        assertFalse(
            preserved.name in listed,
            "a displaced keystore lives in a sibling store and must never appear in the keystore list",
        )
        assertTrue(
            listed.none { it.contains(preserved.name.take(32)) },
            "nor under any other spelling of the same copy",
        )
        // Positive half. Absence assertions alone are satisfied by a listing that returns nothing,
        // so this pins that the listing still does its job while excluding the copy.
        assertTrue(
            keystoreName in listed,
            "and the account's real keystore must still be listed",
        )
    }

    @Test
    fun getAllKeystores_excludesTheCurrentProfilesInternalIdentityStore() = runBlocking {
        File(keystoreDir, "alice.pfx").writeBytes(byteArrayOf(1))
        File(keystoreDir, "alice.recovery.p12").writeBytes(byteArrayOf(1))

        val stores = repository.getAllKeystores()

        assertEquals(listOf(keystoreName), stores.map { it.name })
    }

    @Test
    fun decryptText_rejectsBlankKeyPasswordAfterAliasListing() = runBlocking {
        loadAliases()
        val encrypted = encryptRsa("plain text")

        val result = repository.decryptText(
            keystoreDir.absolutePath, keystoreName, rsaAlias, "", "salt", encrypted,
        )

        assertIncorrectKeyPassword(rsaAlias, result)
    }

    @Test
    fun decryptText_roundTripsWithCorrectKeyPassword() = runBlocking {
        loadAliases()
        val encrypted = encryptRsa("plain text")

        val result = repository.decryptText(
            keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt", encrypted,
        )

        assertEquals("plain text", assertIs<Outcome.Success<String>>(result).value)
    }

    @Test
    fun keystoreKey_preservesStoredJsonWithoutActions() {
        val key = KeystoreKey("alias", "password", KeystoreKeyAlgorithm.RSA, CryptAction.entries.toSet())
        val stored = """{"keyAlias":"alias","keyPassword":"password","keyAlgorithm":"RSA"}"""

        assertEquals(stored, Json.encodeToString(key))
        assertEquals(key.copy(supportedActions = emptySet()), Json.decodeFromString<KeystoreKey>(stored))
    }

    @Test
    fun getKeystoreKey_requiresMatchingCachedMetadata() = runBlocking {
        loadAliases()

        assertNull(repository.getKeystoreKey(localDir.absolutePath, keystoreName, rsaAlias))
        assertNull(repository.getKeystoreKey(keystoreDir.absolutePath, "other.pfx", rsaAlias))
        assertNull(repository.getKeystoreKey(keystoreDir.absolutePath, keystoreName, "missing"))
    }

    @Test
    fun getAliases_clearRevokesUnlockUntilAnotherStoreLookupSucceeds() = runBlocking {
        val refused = Outcome.Error("no longer in keystore session", KeystoreFailure.GetAliasesFailure)
        val path = keystoreDir.absolutePath
        assertEquals(refused, repository.getAliases(path, keystoreName, keystorePassword))
        assertIs<KeystoreLookup.Found>(repository.loadKeystore(path, keystoreName))

        repository.clearKeyStore()

        assertEquals(refused, repository.getAliases(path, keystoreName, keystorePassword))
        repository.getAllKeystores()
        assertEquals(refused, repository.getAliases(path, keystoreName, keystorePassword))
        assertStoreUnloaded()
        loadAliases()
        assertRsaTextRoundTrip()
    }

    @Test
    fun loadKeystore_overtakenByAClearDoesNotAllowUnlocking() = runBlocking {
        val preferences = FakePreferences()
        repository = repositoryWith(
            JvmKeyStoreClient(),
            object : UserPreferences by preferences {
                override suspend fun getUser(): AppUser = preferences.getUser().also { repository.clearKeyStore() }
            },
        )

        assertIs<KeystoreLookup.Found>(repository.loadKeystore(keystoreDir.absolutePath, keystoreName))

        assertIs<Outcome.Error>(repository.getAliases(keystoreDir.absolutePath, keystoreName, keystorePassword))
        assertStoreUnloaded()
    }

    @Test
    fun loadKeystore_afterLogoutDoesNotAllowUnlocking() = runBlocking {
        loadAliases()
        endSession()

        repository.loadKeystore(keystoreDir.absolutePath, keystoreName)

        assertUnlockRefused(noSession = true)
    }

    @Test
    fun loadKeystore_afterNewLoginAllowsUnlockingAgain() = runBlocking {
        loadAliases()
        endSession()
        repository.loadKeystore(keystoreDir.absolutePath, keystoreName)

        startSession()

        loadAliases()
        assertRsaTextRoundTrip()
    }

    @Test
    fun loadKeystore_startedWhileSignedOutCannotUnlockAfterLogin() = runBlocking {
        repository = repositoryWith(
            JvmKeyStoreClient(),
            object : UserPreferences by preferences {
                override suspend fun getUser(): AppUser = preferences.getUser().also { startSession() }
            },
        )
        endSession()

        repository.loadKeystore(keystoreDir.absolutePath, keystoreName)

        assertNotNull(sessionScope.get<VaultSession>(named(VAULT_SESSION_HANDLE)).current)
        assertUnlockRefused()
    }

    @Test
    fun getAliases_scopeClosedDuringReadLeavesNothingLoaded() = runBlocking {
        val session = sessionScope.get<VaultSession>(named(VAULT_SESSION_HANDLE))
        afterStoreRead { sessionScope.close() }
        assertIs<KeystoreLookup.Found>(repository.loadKeystore(keystoreDir.absolutePath, keystoreName))

        val result = repository.getAliases(keystoreDir.absolutePath, keystoreName, keystorePassword)

        assertNull(session.current)
        assertEquals(noSessionError, result)
        assertStoreUnloaded(noSession = true)
    }

    @Test
    fun loadKeystore_unboundSessionDoesNotAllowUnlocking() = runBlocking {
        endSession()
        val session = openSessionScope().get<VaultSession>(named(VAULT_SESSION_HANDLE))
        assertNull(session.current)

        repository.loadKeystore(keystoreDir.absolutePath, keystoreName)

        assertUnlockRefused(noSession = true)
    }

    private val noSessionError = Outcome.Error("Sign in again to use this keystore.", KeystoreFailure.NoSession)

    private suspend fun assertUnlockRefused(noSession: Boolean = false) {
        val expected = if (noSession) {
            noSessionError
        } else {
            Outcome.Error("no longer in keystore session", KeystoreFailure.GetAliasesFailure)
        }
        assertEquals(expected, repository.getAliases(keystoreDir.absolutePath, keystoreName, keystorePassword))
        assertStoreUnloaded(noSession = noSession)
    }

    @Test
    fun restoredProcessReportsNoSessionUntilLogin() = runBlocking {
        assertMissingSession(unboundScope = false)
    }

    @Test
    fun unboundVaultReportsNoSessionUntilLogin() = runBlocking {
        assertMissingSession(unboundScope = true)
    }

    private suspend fun assertMissingSession(unboundScope: Boolean) {
        // Build valid inputs while signed in. The restored process starts with a fresh repository.
        val operations = mutableListOf<RsaOperation>()
        forEachRsaOperation { operations.add(it) }
        sessionScope.close()
        preferences.clear()
        repository = repositoryWith(JvmKeyStoreClient())
        if (unboundScope) {
            sessionScope = openSessionScope()
            assertNull(sessionScope.get<VaultSession>(named(VAULT_SESSION_HANDLE)).current)
        }

        val path = keystoreDir.absolutePath
        val lookup = assertIs<KeystoreLookup.Found>(repository.loadKeystore(path, keystoreName))
        assertEquals(KeystoreFailure.NoSession, lookup.unlockFailure)
        assertEquals(noSessionError, repository.getAliases(path, keystoreName, keystorePassword))
        assertNull(repository.getKeystoreKey(path, keystoreName, rsaAlias))
        val before = outputNames().toSet()
        for (operation in operations) {
            assertEquals(noSessionError, operation.run(keystoreName), operation.name)
            assertEquals(before, outputNames().toSet(), operation.name)
        }

        startSession()
        loadAliases()
        assertRsaTextRoundTrip()
    }

    @Test
    fun getAliases_wrongPasswordClosesThePreviousSession() = runBlocking {
        loadAliases()

        val result = repository.getAliases(keystoreDir.absolutePath, keystoreName, "wrong-password")

        assertEquals(KeystoreFailure.GetAliasesFailure, assertIs<Outcome.Error>(result).cause)
        assertStoreUnloaded()
    }

    @Test
    fun getAliases_missingFileClosesThePreviousSession() = runBlocking {
        loadAliases()
        assertTrue(File(keystoreDir, keystoreName).delete())

        val result = repository.getAliases(keystoreDir.absolutePath, keystoreName, keystorePassword)

        assertIs<Outcome.Error>(result)
        assertStoreUnloaded()
    }

    @Test
    fun getAliases_replacesCachedAliasesOnEveryUnlock() = runBlocking {
        loadAliases()
        editFixtureStore { it.deleteEntry(rsaAlias) }

        loadAliases()

        assertNull(repository.getKeystoreKey(keystoreDir.absolutePath, keystoreName, rsaAlias))
        assertEquals(KeystoreKeyAlgorithm.AES, loadedKey(aesAlias).keyAlgorithm)
    }

    @Test
    fun getAliases_overtakenUnlockReturnsItsAliasesAndKeepsTheNewerStore() = runBlocking {
        val other = copyStore()
        editFixtureStore { it.deleteEntry(rsaAlias) }
        var newer = emptyList<KeystoreKey>()
        afterStoreRead {
            if (it.name == other.name) newer = runBlocking { loadAliases() }
        }

        val older = loadAliases(other.name)

        assertEquals(setOf(rsaAlias, aesAlias), older.map { it.keyAlias }.toSet())
        assertEquals(aesAlias, newer.single().keyAlias)
        assertNull(repository.getKeystoreKey(keystoreDir.absolutePath, keystoreName, rsaAlias))
        assertEquals(KeystoreKeyAlgorithm.AES, loadedKey(aesAlias).keyAlgorithm)
    }

    @Test
    fun getAliases_keepsThePreviousStoreReadableDuringReload() = runBlocking {
        var reloading = false
        var duringReload: KeystoreKey? = null
        afterStoreRead {
            if (reloading) {
                duringReload = runBlocking { repository.getKeystoreKey(keystoreDir.absolutePath, keystoreName, rsaAlias) }
            }
        }
        loadAliases()

        reloading = true
        loadAliases()

        assertEquals(KeystoreKeyAlgorithm.RSA, assertNotNull(duringReload).keyAlgorithm)
    }

    @Test
    fun getAliases_clearDuringUnlockLeavesNothingLoaded() = runBlocking {
        afterStoreRead { repository.clearKeyStore() }

        val aliases = loadAliases()

        assertEquals(setOf(rsaAlias, aesAlias), aliases.map { it.keyAlias }.toSet())
        assertStoreUnloaded()
    }

    @Test
    fun getAliases_doesNotPublishAStoreReplacedDuringUnlock() = runBlocking {
        afterStoreRead { replaceStore() }

        val aliases = loadAliases()

        assertEquals(setOf(rsaAlias, aesAlias), aliases.map { it.keyAlias }.toSet())
        assertStoreUnloaded()
    }

    @Test
    fun getAliases_doesNotPublishAStoreDeletedDuringUnlock() = runBlocking {
        afterStoreRead { assertTrue(File(keystoreDir, keystoreName).delete()) }

        val aliases = loadAliases()

        assertEquals(setOf(rsaAlias, aesAlias), aliases.map { it.keyAlias }.toSet())
        assertStoreUnloaded()
    }

    @Test
    fun getAliases_deletingTheLoadedStoreDoesNotCancelAnotherUnlock() = runBlocking {
        val other = copyStore()
        afterStoreRead {
            if (it.name == other.name) {
                runBlocking {
                    assertTrue(repository.deleteKeystore(keystoreDir.absolutePath, keystoreName, keystorePassword))
                }
            }
        }
        loadAliases()

        loadAliases(other.name)

        assertFalse(File(keystoreDir, keystoreName).exists())
        val key = assertNotNull(repository.getKeystoreKey(keystoreDir.absolutePath, other.name, rsaAlias))
        assertEquals(KeystoreKeyAlgorithm.RSA, key.keyAlgorithm)
    }

    @Test
    fun getAliases_cancellationDuringUnlockKeepsThePreviousStore() = runBlocking {
        val other = copyStore()
        assertFailsWith<CancellationException> {
            coroutineScope {
                val operation = coroutineContext.job
                afterStoreRead { if (it.name == other.name) operation.cancel() }
                loadAliases()
                loadAliases(other.name)
            }
        }

        assertNull(repository.getKeystoreKey(keystoreDir.absolutePath, other.name, rsaAlias))
        assertEquals(KeystoreKeyAlgorithm.RSA, loadedKey(rsaAlias).keyAlgorithm)
        assertRsaTextRoundTrip()
    }

    @Test
    fun getAliases_concurrentUnlocksBothSucceed() = runBlocking {
        val bothRead = CyclicBarrier(2)
        afterStoreRead { bothRead.await(60, TimeUnit.SECONDS) }

        val first = async { loadAliases() }
        val second = async { loadAliases() }

        assertEquals(setOf(rsaAlias, aesAlias), first.await().map { it.keyAlias }.toSet())
        assertEquals(setOf(rsaAlias, aesAlias), second.await().map { it.keyAlias }.toSet())
        assertRsaTextRoundTrip()
    }

    @Test
    fun deleteKeystore_closesTheLoadedStore() = runBlocking {
        loadAliases()

        assertTrue(repository.deleteKeystore(keystoreDir.absolutePath, keystoreName, keystorePassword))

        assertStoreUnloaded()
    }

    @Test
    fun deleteKeystore_deletingAndLookingUpAnotherStoreKeepsTheLoadedStore() = runBlocking {
        val other = copyStore()
        loadAliases()

        assertTrue(repository.deleteKeystore(keystoreDir.absolutePath, other.name, keystorePassword))
        assertEquals(KeystoreLookup.Absent, repository.loadKeystore(keystoreDir.absolutePath, other.name))

        assertEquals(KeystoreKeyAlgorithm.RSA, loadedKey(rsaAlias).keyAlgorithm)
        assertRsaTextRoundTrip()
    }

    @Test
    fun getAllKeystores_closesAReplacedStore() = runBlocking {
        loadAliases()
        replaceStore()

        assertEquals(keystoreName, repository.getAllKeystores().single().name)

        assertStoreUnloaded()
    }

    @Test
    fun getAllKeystores_closesAnotherAccountsStore() = runBlocking {
        var account = "alice"
        repository = repositoryWith(
            JvmKeyStoreClient(),
            object : UserPreferences by FakePreferences() {
                override suspend fun getUser(): AppUser = FakePreferences(account).getUser()
            },
        )
        loadAliases()
        account = "bob"

        assertTrue(repository.getAllKeystores().isEmpty())

        assertStoreUnloaded()
    }

    @Test
    fun loadKeystore_closesAReplacedStoreBeforeUnlock() = runBlocking {
        loadAliases()
        replaceStore()

        assertIs<KeystoreLookup.Found>(repository.loadKeystore(keystoreDir.absolutePath, keystoreName))

        assertStoreUnloaded()
    }

    @Test
    fun updateKeystore_rejectedAdditionClosesAReplacedStore() = runBlocking {
        loadAliases()
        replaceStore()

        assertIs<Outcome.Error>(addRsaKey("new-key", storePassword = "wrong-password"))

        assertStoreUnloaded()
    }

    @Test
    fun getKeystoreKey_doesNotAnswerForAReplacedStore() = runBlocking {
        loadAliases()
        replaceStore()

        assertNull(repository.getKeystoreKey(keystoreDir.absolutePath, keystoreName, rsaAlias))
    }

    @Test
    fun operations_rejectReplacementWithAnotherKeyUnderTheSameAlias() = runBlocking {
        val replacement = replacementStore(KeystoreKey(rsaAlias, rsaPassword, KeystoreKeyAlgorithm.RSA))
        assertChangedStoreRejected { file ->
            Files.copy(replacement.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    }

    @Test
    fun operations_rejectDeletedStore() = runBlocking {
        assertChangedStoreRejected { file -> Files.delete(file.toPath()) }
    }

    @Test
    fun signText_refusesUnreadableFileAttributesAndKeepsTheStoreOpen() = runBlocking {
        val directory = keystoreDir.toPath()
        if (!Files.getFileStore(directory).supportsFileAttributeView("posix")) return@runBlocking
        loadAliases()
        val permissions = Files.getPosixFilePermissions(directory)
        try {
            Files.setPosixFilePermissions(directory, emptySet())
            // A privileged process may still be able to read the file attributes.
            val attributes = catchingCancellable {
                Files.readAttributes(directory.resolve(keystoreName), BasicFileAttributes::class.java)
            }
            if (attributes.exceptionOrNull() !is AccessDeniedException) return@runBlocking

            val sign = RsaOperation("signText") {
                repository.signText(keystoreDir.absolutePath, it, rsaAlias, "plain text", rsaPassword)
            }
            assertOperationRejected(sign, keystoreName)
            assertEquals(KeystoreKeyAlgorithm.RSA, loadedKey(rsaAlias).keyAlgorithm)
        } finally {
            Files.setPosixFilePermissions(directory, permissions)
        }
        assertRsaTextRoundTrip()
    }

    @Test
    fun operations_rejectAnotherStoreAndKeepTheLoadedStoreOpen() = runBlocking {
        val other = copyStore()
        forEachRsaOperation { operation ->
            assertOperationRejected(operation, other.name)
            assertRsaTextRoundTrip(operation.name)
        }
    }

    @Test
    fun operations_keepWorkingAfterListingAndLookingUpAnotherStore() = runBlocking {
        val other = copyStore()
        forEachRsaOperation { operation ->
            repository.getAllKeystores()
            assertIs<KeystoreLookup.Found>(repository.loadKeystore(keystoreDir.absolutePath, other.name), operation.name)

            val value = assertIs<Outcome.Success<*>>(operation.run(keystoreName), operation.name).value
            if (value is Boolean) assertTrue(value, operation.name)
        }
    }

    @Test
    fun signText_acceptsEquivalentKeystoreDirectory() = runBlocking {
        loadAliases()

        assertRsaTextRoundTrip(signingPath = File(keystoreDir, ".").absolutePath)
    }

    @Test
    fun getKeystoreKey_preservesRsaAfterRejectedAliasAddition() = runBlocking {
        loadAliases()

        // Add Key loads the store without listing aliases, and a rejection emits no refresh event.
        assertIs<KeystoreLookup.Found>(repository.loadKeystore(keystoreDir.absolutePath, keystoreName))
        val error = assertIs<Outcome.Error>(addRsaKey(rsaAlias))
        assertEquals(KeystoreFailure.AliasAlreadyExists, error.cause)

        val key = loadedKey(rsaAlias)
        assertEquals(KeystoreKeyAlgorithm.RSA, key.keyAlgorithm)
        assertEquals(CryptAction.entries.toSet(), key.supportedActions)
        assertRsaTextRoundTrip()
    }

    @Test
    fun getKeystoreKey_preservesRsaAfterListingKeystores() = runBlocking {
        loadAliases()

        assertEquals(keystoreName, repository.getAllKeystores().single().name)

        val key = loadedKey(rsaAlias)
        assertEquals(KeystoreKeyAlgorithm.RSA, key.keyAlgorithm)
        assertEquals(CryptAction.entries.toSet(), key.supportedActions)
    }

    @Test
    fun getKeystoreKey_trustedRsaCertificateOnlyEncryptsAndVerifies() = runBlocking {
        val trustedAlias = "trusted"
        editFixtureStore { store ->
            store.setCertificateEntry(trustedAlias, assertNotNull(store.getCertificate(rsaAlias)))
        }
        loadAliases()

        val key = loadedKey(trustedAlias)

        assertEquals(KeystoreKeyAlgorithm.RSA, key.keyAlgorithm)
        assertEquals(setOf(CryptAction.ENCRYPT, CryptAction.VERIFY), key.supportedActions)
        val result = repository.signText(keystoreDir.absolutePath, keystoreName, trustedAlias, "text", rsaPassword)
        assertEquals(KeystoreFailure.UnsupportedKeyOperation, assertIs<Outcome.Error>(result).cause)
    }

    @Test
    fun getKeystoreKey_offersNoActionsForNonRsaCertificate() = runBlocking {
        val provider = BouncyCastleRegistry.provider
        val pair = KeyPairGenerator.getInstance("EC", provider).apply { initialize(256) }.generateKeyPair()
        val name = X500Name("CN=Test")
        val signer = JcaContentSignerBuilder("SHA256withECDSA").setProvider(provider).build(pair.private)
        val certificate = JcaX509v3CertificateBuilder(
            name, BigInteger.ONE, Date(0), Date(4102444800000L), name, pair.public,
        ).build(signer)
        val ecAlias = "ec-key"
        val cert = JcaX509CertificateConverter().setProvider(provider).getCertificate(certificate)
        editFixtureStore { store ->
            store.setKeyEntry(ecAlias, pair.private, keystorePassword.toCharArray(), arrayOf(cert))
        }

        val listed = loadAliases().single { it.keyAlias == ecAlias }
        val key = loadedKey(ecAlias)

        assertEquals(KeystoreKeyAlgorithm.UNKNOWN, listed.keyAlgorithm)
        assertTrue(key.supportedActions.isEmpty())
        val signed = repository.signText(keystoreDir.absolutePath, keystoreName, ecAlias, "text", keystorePassword)
        assertEquals(KeystoreFailure.UnsupportedKeyOperation, assertIs<Outcome.Error>(signed).cause)
    }

    @Test
    fun getKeystoreKey_privateKeyWithoutCertificateOnlyDecryptsAndSigns() = runBlocking {
        // Keep the fixture's encrypted private key bag and omit the certificate bags, as a key-only export does.
        val file = File(keystoreDir, keystoreName)
        val keyBag = PKCS12PfxPdu(file.readBytes()).contentInfos
            .filter { it.contentType == PKCSObjectIdentifiers.data }
            .flatMap { PKCS12SafeBagFactory(it).safeBags.toList() }
            .single { it.type == PKCSObjectIdentifiers.pkcs8ShroudedKeyBag }
        val mac = JcePKCS12MacCalculatorBuilder(NISTObjectIdentifiers.id_sha256)
            .setProvider(BouncyCastleRegistry.provider)
        val keyOnly = PKCS12PfxPduBuilder().addData(keyBag).build(mac, keystorePassword.toCharArray())
        file.writeBytes(keyOnly.encoded)

        val listed = loadAliases().single()
        val key = loadedKey(rsaAlias)

        assertEquals(KeystoreKeyAlgorithm.UNKNOWN, listed.keyAlgorithm)
        assertEquals(KeystoreKeyAlgorithm.UNKNOWN, key.keyAlgorithm)
        assertEquals(setOf(CryptAction.DECRYPT, CryptAction.SIGN), key.supportedActions)
        val signed = repository.signText(keystoreDir.absolutePath, keystoreName, rsaAlias, "text", rsaPassword)
        assertTrue(assertIs<Outcome.Success<String>>(signed).value.isNotBlank())
    }

    @Test
    fun signText_requiresCorrectKeyPasswordAndProducesVerifiableSignature() = runBlocking {
        loadAliases()

        assertIncorrectKeyPassword(rsaAlias,
            repository.signText(keystoreDir.absolutePath, keystoreName, rsaAlias, "plain text", "wrong-password"),
        )
        assertIncorrectKeyPassword(rsaAlias,
            repository.signText(keystoreDir.absolutePath, keystoreName, rsaAlias, "plain text", ""),
        )
        val signature = assertIs<Outcome.Success<String>>(
            repository.signText(keystoreDir.absolutePath, keystoreName, rsaAlias, "plain text", rsaPassword),
        ).value

        assertTrue(
            assertIs<Outcome.Success<Boolean>>(
                repository.verifySignature(keystoreDir.absolutePath, keystoreName, rsaAlias, "plain text", signature),
            ).value,
        )
    }

    @Test
    fun signText_rejectsAesKey() = runBlocking {
        loadAliases()

        val result = repository.signText(keystoreDir.absolutePath, keystoreName, aesAlias, "plain text", aesPassword)

        assertEquals(KeystoreFailure.UnsupportedKeyOperation, assertIs<Outcome.Error>(result).cause)
        assertRsaTextRoundTrip()
    }

    @Test
    fun signText_reportsAnUnloadedStoreAsNotFound() = runBlocking {
        loadAliases()
        repository.clearKeyStore()

        val result = repository.signText(keystoreDir.absolutePath, keystoreName, rsaAlias, "plain text", rsaPassword)

        assertEquals(KeystoreFailure.NotFound, assertIs<Outcome.Error>(result).cause)
    }

    @Test
    fun signFile_rejectsAesKey() = runBlocking {
        loadAliases()
        val path = signatureInputPath()

        val result = repository.signFile(path, keystoreDir.absolutePath, keystoreName, aesAlias, aesPassword)

        assertEquals(KeystoreFailure.UnsupportedKeyOperation, assertIs<Outcome.Error>(result).cause)
        assertRsaFileRoundTrip(path)
    }

    @Test
    fun verifySignature_rejectsMalformedBase64() = runBlocking {
        loadAliases()

        val result = repository.verifySignature(keystoreDir.absolutePath, keystoreName, rsaAlias, "plain text", "%%%")

        assertEquals(KeystoreFailure.MalformedSignature, assertIs<Outcome.Error>(result).cause)
        assertRsaTextRoundTrip()
    }

    @Test
    fun verifySignatureFile_rejectsMalformedBase64() = runBlocking {
        loadAliases()
        val path = signatureInputPath()

        val result = repository.verifySignatureFile(keystoreDir.absolutePath, keystoreName, rsaAlias, path, "%%%")

        assertEquals(KeystoreFailure.MalformedSignature, assertIs<Outcome.Error>(result).cause)
        assertRsaFileRoundTrip(path)
    }

    @Test
    fun verifySignature_rejectsWrongLength() = runBlocking {
        loadAliases()

        val result = repository.verifySignature(keystoreDir.absolutePath, keystoreName, rsaAlias, "plain text", "AQ==")

        assertWrongLengthRejected(result)
        assertRsaTextRoundTrip()
    }

    @Test
    fun verifySignatureFile_rejectsWrongLength() = runBlocking {
        loadAliases()
        val path = signatureInputPath()

        val result = repository.verifySignatureFile(keystoreDir.absolutePath, keystoreName, rsaAlias, path, "AQ==")

        assertWrongLengthRejected(result)
        assertRsaFileRoundTrip(path)
    }

    @Test
    fun verifySignature_returnsFalseForDifferentData() = runBlocking {
        loadAliases()
        val signature = signRsaFile(signatureInputPath())

        val result = repository.verifySignature(keystoreDir.absolutePath, keystoreName, rsaAlias, "changed", signature)

        assertEquals(Outcome.Success(false), result)
    }

    @Test
    fun signatureOperations_translateProviderFailuresWithoutLeakingDetails() = runBlocking {
        val detail = "/private/notes.txt"
        repository = repositoryWith(object : KeystoreClient by JvmKeyStoreClient() {
            override fun sign(privateKey: Key, plainText: String, passPhrase: String): String =
                throw SignatureException(detail)

            override fun verify(publicKey: Key, data: ByteArray, signature: String): Boolean =
                throw IllegalArgumentException(detail)
        })
        loadAliases()

        val signed = repository.signText(keystoreDir.absolutePath, keystoreName, rsaAlias, "text", rsaPassword)
        val verified = repository.verifySignature(keystoreDir.absolutePath, keystoreName, rsaAlias, "text", "AQ==")

        assertEquals(Outcome.Error("Signing failed.", KeystoreFailure.SignFailure), signed)
        assertEquals(Outcome.Error("Signature verification failed.", KeystoreFailure.VerifyFailure), verified)
    }

    @Test
    fun verifySignature_mapsProviderSignatureExceptionToMalformedSignature() = runBlocking {
        repository = repositoryWith(object : KeystoreClient by JvmKeyStoreClient() {
            override fun verify(publicKey: Key, data: ByteArray, signature: String): Boolean =
                throw SignatureException("provider details")
        })
        loadAliases()

        val result = repository.verifySignature(keystoreDir.absolutePath, keystoreName, rsaAlias, "text", "AQ==")

        assertEquals(Outcome.Error("The signature is malformed.", KeystoreFailure.MalformedSignature), result)
    }

    @Test
    fun signatureOperations_rethrowCancellation() = runBlocking<Unit> {
        repository = repositoryWith(object : KeystoreClient by JvmKeyStoreClient() {
            override fun sign(privateKey: Key, plainText: String, passPhrase: String): String =
                throw CancellationException("cancelled")

            override fun verify(publicKey: Key, data: ByteArray, signature: String): Boolean =
                throw CancellationException("cancelled")
        })
        loadAliases()

        assertFailsWith<CancellationException> {
            repository.signText(keystoreDir.absolutePath, keystoreName, rsaAlias, "text", rsaPassword)
        }
        assertFailsWith<CancellationException> {
            repository.verifySignature(keystoreDir.absolutePath, keystoreName, rsaAlias, "text", "AQ==")
        }
    }

    @Test
    fun signFile_rejectsMissingAndEmptyPaths() = runBlocking {
        loadAliases()
        val path = signatureInputPath()

        for (invalidPath in listOf(File(localDir, "missing.txt").absolutePath, "")) {
            val result = repository.signFile(invalidPath, keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword)

            val error = assertIs<Outcome.Error>(result, "Expected an error for path '$invalidPath'")
            assertEquals(KeystoreFailure.FileUnavailable, error.cause)
            assertRsaFileRoundTrip(path)
        }
    }

    @Test
    fun verifySignatureFile_rejectsMissingAndEmptyPaths() = runBlocking {
        loadAliases()
        val path = signatureInputPath()
        val signature = signRsaFile(path)

        for (invalidPath in listOf(File(localDir, "missing.txt").absolutePath, "")) {
            val result = repository.verifySignatureFile(
                keystoreDir.absolutePath, keystoreName, rsaAlias, invalidPath, signature,
            )

            val error = assertIs<Outcome.Error>(result, "Expected an error for path '$invalidPath'")
            assertEquals(KeystoreFailure.FileUnavailable, error.cause)
            assertRsaFileRoundTrip(path)
        }
    }

    @Test
    fun encryptText_rsaSucceedsWithBlankKeyPassword() = runBlocking<Unit> {
        loadAliases()

        val result = repository.encryptText(
            keystoreDir.absolutePath, keystoreName, rsaAlias, "", "salt", "plain text",
        )

        assertIs<Outcome.Success<*>>(result)
    }

    @Test
    fun encryptAndSignFile_publishesSignedEnvelopeWithItsNonce() = runBlocking {
        loadAliases()
        val original = byteArrayOf(0, -1, 42, 10, -128)
        val source = File(localDir, "message.bin").apply { writeBytes(original) }

        val result = repository.encryptAndSignFile(encryptRequest(source))

        val signed = assertIs<Outcome.Success<SignedEncryptedFile>>(result).value
        val published = File(signed.encryptedData.ciphertextOrPath)
        assertEquals(listOf("message_encrypted.bin"), outputNames())
        assertEquals(File(outputDir, "message_encrypted.bin").canonicalPath, published.absolutePath)
        val envelope = published.readBytes()
        // The two bytes after the magic, version and key type hold the big-endian wrapped key length.
        val wrappedLength = ((envelope[6].toInt() and 0xff) shl 8) or (envelope[7].toInt() and 0xff)
        val nonceStart = 8 + wrappedLength
        assertContentEquals(
            envelope.copyOfRange(nonceStart, nonceStart + 12),
            Base64.getDecoder().decode(assertNotNull(signed.encryptedData.cipherIv)),
        )
        val verified = repository.verifySignatureFile(
            keystoreDir.absolutePath, keystoreName, rsaAlias, published.absolutePath, signed.signature,
        )
        assertEquals(Outcome.Success(true), verified)
        val decrypted = repository.decryptFile(
            keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt", published.absolutePath,
        )
        assertContentEquals(original, File(assertIs<Outcome.Success<String>>(decrypted).value).readBytes())
    }

    @Test
    fun combinedFileOperations_rejectInputThatIsNotARegularFile() = runBlocking {
        loadAliases()
        // A device reads without error, so only the regular-file check refuses it.
        val device = File("/dev/null").takeIf { it.exists() }
        for (source in listOfNotNull(localDir, File(localDir, "missing.bin"), device)) {
            val encrypted = repository.encryptAndSignFile(encryptRequest(source))
            val decrypted = repository.decryptAndVerifyFile(decryptRequest(source, "signature"))

            val expected = Outcome.Error("Could not read the selected file.", KeystoreFailure.FileUnavailable)
            assertEquals(expected, encrypted, source.name)
            assertEquals(expected, decrypted, source.name)
        }
        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun combinedFileOperations_reportBlockedOutputDirectory() = runBlocking {
        loadAliases()
        val source = encryptedInput()
        val signature = signRsaFile(source.absolutePath)
        outputDir.writeText("existing file")
        val before = assertNotNull(localDir.list()).toSet()

        val encrypted = repository.encryptAndSignFile(encryptRequest(source))
        val decrypted = repository.decryptAndVerifyFile(decryptRequest(source, signature))

        val message = "Could not write the output file."
        assertEquals(Outcome.Error(message, KeystoreFailure.EncryptFailure), encrypted)
        assertEquals(Outcome.Error(message, KeystoreFailure.DecryptFailure), decrypted)
        assertEquals("existing file", outputDir.readText())
        assertEquals(before, assertNotNull(localDir.list()).toSet())
    }

    @Test
    fun combinedFileOperations_rejectAesWithoutPublishing() = runBlocking {
        loadAliases()
        val source = File(localDir, "message.bin").apply { writeText("private") }
        val encrypt = encryptRequest(source).copy(keyAlias = aesAlias, keyPassword = aesPassword)
        val decrypt = decryptRequest(source, "signature").copy(keyAlias = aesAlias, keyPassword = aesPassword)

        val signed = repository.encryptAndSignFile(encrypt)
        val verified = repository.decryptAndVerifyFile(decrypt)

        assertEquals(KeystoreFailure.UnsupportedKeyOperation, assertIs<Outcome.Error>(signed).cause)
        assertEquals(KeystoreFailure.UnsupportedKeyOperation, assertIs<Outcome.Error>(verified).cause)
        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun encryptAndSignFile_signingFailureLeavesNoOutput() = runBlocking {
        var duringSigning = emptyList<String>()
        repository = repositoryWith(object : KeystoreClient by JvmKeyStoreClient() {
            override fun signBytes(privateKey: Key, data: ByteArray): String {
                duringSigning = outputNames()
                throw SignatureException("signing failed")
            }
        })
        loadAliases()
        val source = File(localDir, "message.txt").apply { writeText("private") }

        val result = repository.encryptAndSignFile(encryptRequest(source))

        assertEquals(KeystoreFailure.SignFailure, assertIs<Outcome.Error>(result).cause)
        assertTrue(duringSigning.single().endsWith(".partial"))
        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun decryptAndVerifyFile_publishesOnlyVerifiedPlaintext() = runBlocking {
        loadAliases()
        val source = encryptedInput()
        val signature = signRsaFile(source.absolutePath)

        val result = repository.decryptAndVerifyFile(decryptRequest(source, signature))

        val published = File(assertIs<Outcome.Success<String>>(result).value)
        assertEquals(listOf("message_decrypted.bin"), outputNames())
        assertEquals(File(outputDir, "message_decrypted.bin").canonicalPath, published.absolutePath)
        assertEquals("private text", published.readText())
    }

    @Test
    fun decryptAndVerifyFile_mismatchedSignatureLeavesNoOutput() = runBlocking {
        loadAliases()
        val source = encryptedInput()
        val otherSignature = signRsaFile(signatureInputPath())

        val result = repository.decryptAndVerifyFile(decryptRequest(source, otherSignature))

        assertEquals(KeystoreFailure.SignatureNotValid, assertIs<Outcome.Error>(result).cause)
        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun decryptAndVerifyFile_malformedSignatureLeavesNoOutput() = runBlocking {
        loadAliases()
        val source = encryptedInput()

        val result = repository.decryptAndVerifyFile(decryptRequest(source, "%%%"))

        assertEquals(KeystoreFailure.MalformedSignature, assertIs<Outcome.Error>(result).cause)
        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun decryptAndVerifyFile_verifiesTheBytesDecryptedBeforeSourceReplacement() = runBlocking {
        val delegate = JvmKeyStoreClient()
        val source = File(localDir, "message.bin")
        var unwraps = 0
        repository = repositoryWith(object : KeystoreClient by delegate {
            override fun unwrapKey(keyStore: KeyStore, alias: String, password: CharArray): Key? {
                unwraps++
                return delegate.unwrapKey(keyStore, alias, password)
            }

            override fun decryptBytes(key: Key, ciphertext: ByteArray, aad: ByteArray): ByteArray =
                delegate.decryptBytes(key, ciphertext, aad).also { source.writeText("replacement") }
        })
        loadAliases()
        encryptedInput(source)
        val signature = signRsaFile(source.absolutePath)
        unwraps = 0

        val result = repository.decryptAndVerifyFile(decryptRequest(source, signature))

        assertEquals(1, unwraps)
        assertEquals("replacement", source.readText())
        assertEquals("private text", File(assertIs<Outcome.Success<String>>(result).value).readText())
    }

    @Test
    fun encryptAndSignFile_signsTheEnvelopeAfterSourceReplacement() = runBlocking {
        val delegate = JvmKeyStoreClient()
        val source = File(localDir, "message.txt").apply { writeText("original") }
        repository = repositoryWith(object : KeystoreClient by delegate {
            override fun encryptBytes(key: Key, plaintext: ByteArray, aad: ByteArray): EncryptedBytes =
                delegate.encryptBytes(key, plaintext, aad).also { source.writeText("replacement") }
        })
        loadAliases()

        val result = repository.encryptAndSignFile(encryptRequest(source))

        assertEquals("replacement", source.readText())
        val signed = assertIs<Outcome.Success<SignedEncryptedFile>>(result).value
        val path = signed.encryptedData.ciphertextOrPath
        val verified = repository.verifySignatureFile(keystoreDir.absolutePath, keystoreName, rsaAlias, path, signed.signature)
        assertEquals(Outcome.Success(true), verified)
        val decrypted = repository.decryptFile(keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt", path)
        assertEquals("original", File(assertIs<Outcome.Success<String>>(decrypted).value).readText())
    }

    @Test
    fun encryptAndSignFile_cancellationDuringSigningLeavesNoOutput() = runBlocking {
        val delegate = JvmKeyStoreClient()
        val source = File(localDir, "message.txt").apply { writeText("original") }
        var signed = false

        assertFailsWith<CancellationException> {
            coroutineScope {
                val operation = coroutineContext.job
                repository = repositoryWith(object : KeystoreClient by delegate {
                    override fun signBytes(privateKey: Key, data: ByteArray): String =
                        delegate.signBytes(privateKey, data).also {
                            signed = true
                            operation.cancel()
                        }
                })
                loadAliases()
                repository.encryptAndSignFile(encryptRequest(source))
            }
        }

        assertTrue(signed)
        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun decryptAndVerifyFile_cancellationDuringVerificationLeavesNoOutput() = runBlocking {
        val delegate = JvmKeyStoreClient()
        var verified = false

        assertFailsWith<CancellationException> {
            coroutineScope {
                val operation = coroutineContext.job
                repository = repositoryWith(object : KeystoreClient by delegate {
                    override fun verify(publicKey: Key, data: ByteArray, signature: String): Boolean =
                        delegate.verify(publicKey, data, signature).also {
                            verified = it
                            operation.cancel()
                        }
                })
                loadAliases()
                val source = encryptedInput()
                val signature = signRsaFile(source.absolutePath)
                repository.decryptAndVerifyFile(decryptRequest(source, signature))
            }
        }

        assertTrue(verified)
        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun decryptFile_cancellationDuringWriteLeavesNoOutput() = runBlocking {
        cancelDuringWrite { decryptRsaFile(encryptedInput()) }

        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun encryptFile_cancellationDuringWriteLeavesNoOutput() = runBlocking {
        val source = File(localDir, "message.txt").apply { writeText("original") }

        cancelDuringWrite {
            repository.encryptFile(
                keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt", source.absolutePath,
            )
        }

        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun decryptFile_cancellationBeforeCallerResumesLeavesNoOutput() = runBlocking {
        cancelAfterIo(prepare = { encryptedInput() }) { source -> decryptRsaFile(source) }

        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun encryptFile_cancellationBeforeCallerResumesLeavesNoOutput() = runBlocking {
        cancelAfterIo(prepare = { File(localDir, "message.txt").apply { writeText("original") } }) { source ->
            repository.encryptFile(
                keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt", source.absolutePath,
            )
        }

        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun encryptAndSignFile_cancellationBeforeCallerResumesLeavesNoOutput() = runBlocking {
        cancelAfterIo(prepare = { File(localDir, "message.txt").apply { writeText("original") } }) { source ->
            repository.encryptAndSignFile(encryptRequest(source))
        }

        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun decryptAndVerifyFile_cancellationBeforeCallerResumesLeavesNoOutput() = runBlocking {
        cancelAfterIo(prepare = {
            val source = encryptedInput()
            decryptRequest(source, signRsaFile(source.absolutePath))
        }) { request -> repository.decryptAndVerifyFile(request) }

        assertEquals(emptyList(), outputNames())
    }

    @Test
    fun decryptFile_cancellationDuringWritePreservesOnlyExistingOutput() = runBlocking {
        outputDir.mkdirs()
        val existing = File(outputDir, "message_decrypted.bin").apply { writeText("earlier result") }

        cancelDuringWrite { decryptRsaFile(encryptedInput()) }

        assertEquals("earlier result", existing.readText())
        assertEquals(listOf(existing.name), outputNames())
    }

    @Test
    fun decryptFile_retryAfterCancellationUsesFirstFreeName() = runBlocking {
        val source = File(localDir, "message.bin")
        cancelDuringWrite { decryptRsaFile(encryptedInput(source)) }

        val result = assertIs<Outcome.Success<String>>(decryptRsaFile(source))

        assertEquals(listOf("message_decrypted.bin"), outputNames())
        assertEquals(File(outputDir, "message_decrypted.bin").canonicalPath, result.value)
        assertEquals("private text", File(result.value).readText())
    }

    private suspend fun decryptRsaFile(source: File) = repository.decryptFile(
        keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt", source.absolutePath,
    )

    private suspend fun cancelDuringWrite(operation: suspend () -> Unit) {
        lateinit var client: CancellingWriteClient
        assertFailsWith<CancellationException> {
            coroutineScope {
                client = CancellingWriteClient(coroutineContext.job)
                repository = repositoryWith(client)
                loadAliases()
                assertFailsWith<CancellationException> { operation() }
            }
        }
        assertTrue(client.wrote)
    }

    private class CancellingWriteClient(
        private val caller: Job,
        private val delegate: KeystoreClient = JvmKeyStoreClient(),
    ) : KeystoreClient by delegate {
        var wrote = false
            private set

        private fun write(path: String, bytes: ByteArray) {
            val split = bytes.size / 2
            File(path).outputStream().use { output ->
                output.write(bytes, 0, split)
                caller.cancel()
                output.write(bytes, split, bytes.size - split)
            }
            wrote = true
        }

        override fun decryptFile(
            secretKey: Key,
            cipherFilePath: String,
            decryptedFilePath: String,
            cipherIv: String,
            keyPassword: String,
        ): Outcome<String> {
            if (wrote) return delegate.decryptFile(secretKey, cipherFilePath, decryptedFilePath, cipherIv, keyPassword)
            val ciphertext = File(cipherFilePath).readBytes()
            write(decryptedFilePath, delegate.decryptBytes(secretKey, ciphertext, cipherIv.encodeToByteArray()))
            return Outcome.Success(decryptedFilePath)
        }

        override fun encryptFile(
            filePath: String,
            newFilePath: String,
            publicKey: Key,
            cipherIv: ByteArray,
        ): Outcome<EncryptedData> {
            val encrypted = delegate.encryptBytes(publicKey, File(filePath).readBytes(), cipherIv)
            write(newFilePath, encrypted.bytes)
            val nonce = Base64.getEncoder().encodeToString(encrypted.nonce)
            return Outcome.Success(EncryptedData(newFilePath, nonce))
        }
    }

    private suspend fun <T> cancelAfterIo(prepare: suspend () -> T, operation: suspend (T) -> Unit) = coroutineScope {
        val contexts = object : CoroutinesContextFacade by DefaultContextFacade() {
            override var io: CoroutineContext = Dispatchers.IO
        }
        repository = repositoryWith(JvmKeyStoreClient(), contexts = contexts)
        loadAliases()
        val input = prepare()

        val start = CountDownLatch(1)
        val returned = CountDownLatch(1)
        contexts.io = object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) {
                thread {
                    start.await()
                    block.run()
                    returned.countDown()
                }
            }
        }

        // Let the child suspend before IO can finish, then block the event loop until cancellation.
        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            assertFailsWith<CancellationException> { operation(input) }
        }
        start.countDown()
        assertTrue(returned.await(60, TimeUnit.SECONDS), "The IO block did not return")
        assertTrue(job.isActive)
        val output = File(outputDir, outputNames().single())
        assertTrue(output.isFile && output.length() > 0)
        job.cancelAndJoin()
        assertTrue(job.isCancelled)
    }

    @Test
    fun encryptFile_writesWhereThePlatformSaysNotBesideTheSource() = runBlocking<Unit> {
        loadAliases()
        val sourceDir = File(localDir, "elsewhere").apply { mkdirs() }
        val source = File(sourceDir, "notes.txt").apply { writeText("secret") }

        val outcome = repository.encryptFile(
            keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt", source.absolutePath,
        )

        val produced = File(assertIs<Outcome.Success<ai.passman.domain.crypto.model.EncryptedData>>(outcome).value.ciphertextOrPath)
        assertEquals(File(localDir, "crypt").canonicalFile, produced.canonicalFile.parentFile)
    }

    @Test
    fun encryptFile_reportsAMissingSourceInsteadOfThrowing() = runBlocking<Unit> {
        loadAliases()

        val result = repository.encryptFile(
            keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt",
            File(localDir, "no-such-file.txt").absolutePath,
        )

        assertIs<Outcome.Error>(result)
    }

    @Test
    fun decryptFile_reportsAMissingSourceInsteadOfThrowing() = runBlocking<Unit> {
        loadAliases()

        val result = repository.decryptFile(
            keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt",
            File(localDir, "no-such-file.txt").absolutePath,
        )

        assertIs<Outcome.Error>(result)
    }

    @Test
    fun aesText_requiresTheExactOriginalSaltAndRoundTripsWithoutSalt() = runBlocking {
        loadAliases()
        val path = keystoreDir.absolutePath
        val salt = "  café 雪  "
        suspend fun encrypt(salt: String): String = assertIs<Outcome.Success<EncryptedData>>(
            repository.encryptText(path, keystoreName, aesAlias, aesPassword, salt, "plain text"),
        ).value.ciphertextOrPath

        val encrypted = encrypt(salt)
        // A decomposed accent looks the same but changes the authenticated UTF-8 bytes.
        for (wrongSalt in listOf("", salt.trim(), "  cafe\u0301 雪  ")) {
            val result = repository.decryptText(path, keystoreName, aesAlias, aesPassword, wrongSalt, encrypted)
            assertIs<Outcome.Error>(result)
        }
        val decrypted = repository.decryptText(path, keystoreName, aesAlias, aesPassword, salt, encrypted)
        assertEquals(Outcome.Success("plain text"), decrypted)

        val unsalted = encrypt("")
        val recovered = repository.decryptText(path, keystoreName, aesAlias, aesPassword, "", unsalted)
        assertEquals(Outcome.Success("plain text"), recovered)
    }

    @Test
    fun aesFile_requiresTheExactOriginalSaltAndLeavesNoOutputOnFailure() = runBlocking {
        loadAliases()
        val path = keystoreDir.absolutePath
        val salt = "  café 雪  "
        val original = byteArrayOf(0, -1, 42, 10, -128)
        val source = File(localDir, "message.bin").apply { writeBytes(original) }
        suspend fun encrypt(salt: String): String = assertIs<Outcome.Success<EncryptedData>>(
            repository.encryptFile(path, keystoreName, aesAlias, aesPassword, salt, source.absolutePath),
        ).value.ciphertextOrPath

        val encrypted = encrypt(salt)
        val before = outputNames().toSet()
        for (wrongSalt in listOf("", salt.trim(), "  cafe\u0301 雪  ")) {
            val result = repository.decryptFile(path, keystoreName, aesAlias, aesPassword, wrongSalt, encrypted)
            assertIs<Outcome.Error>(result)
            assertEquals(before, outputNames().toSet())
        }
        val decrypted = repository.decryptFile(path, keystoreName, aesAlias, aesPassword, salt, encrypted)
        assertContentEquals(original, File(assertIs<Outcome.Success<String>>(decrypted).value).readBytes())

        val unsalted = encrypt("")
        val recovered = repository.decryptFile(path, keystoreName, aesAlias, aesPassword, "", unsalted)
        assertContentEquals(original, File(assertIs<Outcome.Success<String>>(recovered).value).readBytes())
    }

    @Test
    fun aesAlias_isListedAndRequiresCorrectPasswordForEncryptAndDecrypt() = runBlocking {
        val aliases = loadAliases()
        assertEquals(KeystoreKeyAlgorithm.AES, aliases.single { it.keyAlias == aesAlias }.keyAlgorithm)

        assertIncorrectKeyPassword(aesAlias,
            repository.encryptText(keystoreDir.absolutePath, keystoreName, aesAlias, "wrong-password", "salt", "plain text"),
        )
        val encrypted = assertIs<Outcome.Success<ai.passman.domain.crypto.model.EncryptedData>>(
            repository.encryptText(keystoreDir.absolutePath, keystoreName, aesAlias, aesPassword, "salt", "plain text"),
        ).value.ciphertextOrPath
        val decrypted = repository.decryptText(
            keystoreDir.absolutePath, keystoreName, aesAlias, aesPassword, "salt", encrypted,
        )

        assertEquals("plain text", assertIs<Outcome.Success<String>>(decrypted).value)
    }

    @Test
    fun getKeystoreKey_returnsCachedAlgorithmAndActionsForRsaAndAes() = runBlocking {
        loadAliases()

        val rsaKey = loadedKey(rsaAlias)
        val aesKey = loadedKey(aesAlias)

        assertEquals(KeystoreKeyAlgorithm.RSA, rsaKey.keyAlgorithm)
        assertEquals(CryptAction.entries.toSet(), rsaKey.supportedActions)
        assertEquals(KeystoreKeyAlgorithm.AES, aesKey.keyAlgorithm)
        assertEquals(setOf(CryptAction.ENCRYPT, CryptAction.DECRYPT), aesKey.supportedActions)
    }

    /**
     * A keystore named after the account is refused, and the identity store is left alone.
     *
     * `createKeyStore` appends `.pfx` unless the requested name already ends in it, and the identity
     * store is `<username>.pfx` in the same directory. So for the account `alice`, a keystore called
     * `alice` used to resolve to `keystore/alice/alice.pfx` — the account's RSA identity, which the
     * vault's key material is sealed under and of which nothing else holds a copy — and
     * `JvmKeyStoreClient.createKeyStore` published it with a truncating `outputStream()`, taking no
     * `IdentityStoreLock`. Two words in a "new keystore" form destroyed the account.
     *
     * Refused by **name** rather than ordered by lock, deliberately. The artifact-directory lock this
     * branch adds makes the overwrite orderly; it does not make it survivable. Nothing legitimate
     * wants to write that name except an identity-store commit.
     *
     * Asserted through the repository rather than by recomputing the filename here: the collision is
     * a property of the app's own name derivation, and a test that spelled `alice.pfx` itself would
     * only be checking a copy of the rule it is supposed to be testing.
     */
    @Test
    fun createKeyStore_refusesTheAccountsOwnNameAndLeavesTheIdentityStoreIntact() = runBlocking {
        val identityStore = File(keystoreDir, "alice.pfx")
        val identityBytes = ByteArray(64) { 0x7F }
        identityStore.writeBytes(identityBytes)

        val outcome = repository.createKeyStore(
            ai.passman.domain.keystore.CreateKeyStore.CreateRequest(
                // The account name, not a path and not a filename. Exactly what the UI field takes.
                keystoreName = "alice",
                keystorePassword = "collision-password",
                keyAlgorithm = KeystoreKeyAlgorithm.RSA,
                keyAlias = "main",
                aliasPassword = "collision-password",
                keystoreType = KeyStoreType.PKCS12,
            ),
        )

        assertIs<Outcome.Error>(outcome, "creating a keystore at the identity store's name must fail")
        assertContentEquals(
            identityBytes,
            identityStore.readBytes(),
            "and must not have touched the identity store on its way to failing",
        )
    }

    /**
     * A keystore name is not a path, and treating it as one destroyed *another account's* identity.
     *
     * The requested name is concatenated straight into a path — `File(folder, keystoreName)` — and
     * the guard that came before this one compared whole strings. So `../bob/bob` was a keystore name
     * that resolved into Bob's directory, matched nothing, and truncated `bob.pfx` with a fresh
     * store: one user destroying another user's RSA identity from the new-keystore form, while
     * holding only their own directory's lock. `./alice` reached Alice's own identity store the same
     * way.
     *
     * The guard now resolves the destination with the filesystem and requires it to be a direct child
     * of the account's keystore directory, which is why every spelling below is refused by the same
     * check rather than by an enumeration of the tricks.
     */
    @Test
    fun createKeyStore_refusesANameThatIsReallyAPath() = runBlocking {
        val bobDir = File(localDir, "keystore${File.separator}bob").apply { mkdirs() }
        val bobIdentity = File(bobDir, "bob.pfx")
        val bobBytes = ByteArray(64) { 0x5A }
        bobIdentity.writeBytes(bobBytes)
        val aliceIdentity = File(keystoreDir, "alice.pfx")
        val aliceBytes = ByteArray(64) { 0x7F }
        aliceIdentity.writeBytes(aliceBytes)

        listOf("../bob/bob", "./alice", "alice/../alice", "../bob/bob.pfx").forEach { typed ->
            val outcome = repository.createKeyStore(
                ai.passman.domain.keystore.CreateKeyStore.CreateRequest(
                    keystoreName = typed,
                    keystorePassword = "traversal-password",
                    keyAlgorithm = KeystoreKeyAlgorithm.RSA,
                    keyAlias = "main",
                    aliasPassword = "traversal-password",
                    keystoreType = KeyStoreType.PKCS12,
                ),
            )
            assertIs<Outcome.Error>(outcome, "\"$typed\" is a path, not a keystore name, and must be refused")
        }

        assertContentEquals(bobBytes, bobIdentity.readBytes(), "another account's identity must be untouched")
        assertContentEquals(aliceBytes, aliceIdentity.readBytes(), "and so must this account's")
    }

    /**
     * The Unicode bypass, which a name comparison could not see.
     *
     * For the account `café` spelled NFC, a keystore named `café` spelled NFD is a different Kotlin
     * string but the same file on APFS and NTFS — so a guard that folded only case waved it through
     * and `createKeyStore` truncated the identity store. Resolving the destination through the
     * filesystem is what closes it: `getCanonicalPath` returns an existing file's on-disk spelling,
     * so both forms canonicalise onto the same path.
     *
     * The identity store has to exist for that resolution to happen, which is exactly the case worth
     * guarding — if it does not exist there is nothing to destroy. Both spellings are written with
     * escapes so an editor cannot normalise the source and leave this comparing a string to itself.
     */
    @Test
    fun createKeyStore_refusesADecomposedSpellingOfTheAccountsOwnName() = runBlocking {
        val nfc = "caf\u00E9"
        val nfd = "cafe\u0301"
        check(nfc.length + 1 == nfd.length) { "precondition: two spellings of one name" }

        val accountDir = File(localDir, "keystore${File.separator}$nfc").apply { mkdirs() }
        val identity = File(accountDir, "$nfc.pfx")
        val identityBytes = ByteArray(64) { 0x3C }
        identity.writeBytes(identityBytes)
        // Skipped, not asserted, on a filesystem that keeps the two normal forms apart. On ext4 they
        // are genuinely different files, so there is nothing here to guard and nothing to test — and
        // a `check` would have failed the whole desktop suite on Linux CI, which is where this runs.
        //
        // The cost is that this test is inert on CI, so the guard it covers would have no automated
        // coverage there at all. `createKeyStore_refusesASymlinkedSpellingOfTheIdentityStore` exists
        // for that: it exercises the same canonical resolution through a symlink, which every
        // filesystem this ships on resolves the same way.
        if (!File(accountDir, "$nfd.pfx").exists()) return@runBlocking

        val accented = LocalKeystoreRepository(
            platform = FakePlatform(localDir),
            userPreferences = FakePreferences(nfc),
            keyStoreClient = JvmKeyStoreClient(),
            coroutinesContextFacade = DefaultContextFacade(),
            keystoreTransferService = FakeTransferService(),
        )

        val outcome = accented.createKeyStore(
            ai.passman.domain.keystore.CreateKeyStore.CreateRequest(
                keystoreName = nfd,
                keystorePassword = "nfd-password",
                keyAlgorithm = KeystoreKeyAlgorithm.RSA,
                keyAlias = "main",
                aliasPassword = "nfd-password",
                keystoreType = KeyStoreType.PKCS12,
            ),
        )

        assertIs<Outcome.Error>(outcome, "an NFD spelling of the account name resolves onto the identity store")
        assertContentEquals(identityBytes, identity.readBytes(), "which must therefore be untouched")
    }

    /**
     * A symlinked spelling of the identity store is refused — and this one runs everywhere.
     *
     * The guard's substance is that it asks the *filesystem* which file a name denotes instead of
     * comparing strings. Unicode normal form is the case that motivated it, but that can only be
     * tested where the filesystem folds, which excludes Linux CI. A symlink is the same property
     * expressed in a way every filesystem agrees on: two names, one file, and `canonicalFile`
     * resolves both onto it.
     *
     * So this is the test that keeps the guard covered on CI. If it ever starts passing for the
     * wrong reason, the Unicode one will not be there to catch it.
     */
    @Test
    fun createKeyStore_refusesASymlinkedSpellingOfTheIdentityStore() = runBlocking {
        val identity = File(keystoreDir, "alice.pfx")
        val identityBytes = ByteArray(64) { 0x7F }
        identity.writeBytes(identityBytes)
        java.nio.file.Files.createSymbolicLink(
            File(keystoreDir, "shortcut.pfx").toPath(),
            identity.toPath(),
        )

        val outcome = repository.createKeyStore(
            ai.passman.domain.keystore.CreateKeyStore.CreateRequest(
                keystoreName = "shortcut",
                keystorePassword = "symlink-password",
                keyAlgorithm = KeystoreKeyAlgorithm.RSA,
                keyAlias = "main",
                aliasPassword = "symlink-password",
                keystoreType = KeyStoreType.PKCS12,
            ),
        )

        assertIs<Outcome.Error>(outcome, "a name that resolves onto the identity store must be refused")
        assertContentEquals(
            identityBytes,
            identity.readBytes(),
            "and the identity store must be untouched, whichever name was used to reach it",
        )
    }

    /**
     * The guard refuses a nameless keystore without refusing an odd but legitimate one.
     *
     * `""`, whitespace and `"/"` all reduce to the hidden file `.pfx` — a keystore with no name,
     * which `getAllKeystores` would list. `"..."` produces `....pfx`, which is odd and perfectly
     * valid; an earlier version of this guard trimmed dots before testing for empty and refused it,
     * which is a worse bug than the cosmetic one it was closing.
     */
    @Test
    fun createKeyStore_refusesANamelessKeystoreButAllowsAnOddOne() = runBlocking<Unit> {
        listOf("", "   ", "\u2003", "/").forEach { typed ->
            assertIs<Outcome.Error>(
                repository.createKeyStore(request(typed)),
                "\"$typed\" names no keystore and must be refused",
            )
        }

        assertIs<Outcome.Success<*>>(
            repository.createKeyStore(request("...")),
            "\"...\" is an odd name, not an invalid one",
        )
    }

    private fun request(name: String) = ai.passman.domain.keystore.CreateKeyStore.CreateRequest(
        keystoreName = name,
        keystorePassword = "name-guard-password",
        keyAlgorithm = KeystoreKeyAlgorithm.RSA,
        keyAlias = "main",
        aliasPassword = "name-guard-password",
        keystoreType = KeyStoreType.PKCS12,
    )

    /**
     * Import refuses a trailing-dot spelling too.
     *
     * `unbundle` trims trailing dots and spaces before matching an inbound entry, because Windows
     * folds `alice.pfx.` onto `alice.pfx`. Import keeps the source's own filename, so the same
     * spelling arrives by a different door; the guard trims the same way rather than leaving the two
     * comparisons to disagree about what names the identity store.
     */
    @Test
    fun importKeystoreFile_refusesATrailingDotSpellingOfTheIdentityStore() = runBlocking {
        val identity = File(keystoreDir, "alice.pfx")
        val identityBytes = ByteArray(64) { 0x7F }
        identity.writeBytes(identityBytes)
        val incoming = File(localDir, "alice.pfx.").apply { writeBytes(ByteArray(32) { 0x2A }) }

        val outcome = repository.importKeystoreFile(incoming.absolutePath)

        assertIs<Outcome.Error>(outcome, "a trailing-dot spelling names the identity store on Windows")
        assertContentEquals(identityBytes, identity.readBytes())
    }

    /**
     * Whatever the user types, the result is never the identity store.
     *
     * Stated as the invariant rather than as "these spellings are refused", because the two are not
     * the same and only the invariant is what matters. `ALICE.pfx` is refused: it already ends in
     * `.pfx`, so it is taken as the filename and folds onto `alice.pfx` — which the guard has to
     * catch case-insensitively, since APFS and NTFS resolve both to one file. `Alice.PFX` is
     * *accepted*, because the extension check is case-sensitive and appends, producing
     * `Alice.PFX.pfx` — an odd name, but a different file, so nothing is destroyed.
     *
     * Asserting refusal for that second case would have been asserting a rule the app does not have
     * and does not need. Left as an observation rather than "fixed": making the extension check
     * case-insensitive would stop `getAllKeystores` from listing the result, since it filters on a
     * case-sensitive extension, so a user would create a keystore and not see it.
     */
    @Test
    fun createKeyStore_neverLandsOnTheIdentityStoreWhateverTheUserTypes() = runBlocking {
        val identityStore = File(keystoreDir, "alice.pfx")
        val identityBytes = ByteArray(64) { 0x7F }
        identityStore.writeBytes(identityBytes)

        listOf("alice", "alice.pfx", "ALICE.pfx", "Alice.PFX").forEach { typed ->
            val outcome = repository.createKeyStore(
                ai.passman.domain.keystore.CreateKeyStore.CreateRequest(
                    keystoreName = typed,
                    keystorePassword = "collision-password",
                    keyAlgorithm = KeystoreKeyAlgorithm.RSA,
                    keyAlias = "main",
                    aliasPassword = "collision-password",
                    keystoreType = KeyStoreType.PKCS12,
                ),
            )

            if (outcome is Outcome.Success<*>) {
                val info = outcome.value as ai.passman.domain.keystore.model.KeyStoreInfo
                assertTrue(
                    !File(info.path, info.name).absolutePath
                        .equals(identityStore.absolutePath, ignoreCase = true),
                    "\"$typed\" was accepted, so it must not have resolved to the identity store",
                )
            }
            assertContentEquals(
                identityBytes,
                identityStore.readBytes(),
                "\"$typed\" must leave the identity store byte for byte as it was",
            )
        }
    }

    /**
     * Import preserves a keystore it would have replaced, instead of destroying it.
     *
     * Same door as the PGP import: the source's filename can match one already in the directory, and
     * `Files.copy(REPLACE_EXISTING)` overwrote it. The identity store was already refused by name;
     * every other keystore was simply lost.
     */
    @Test
    fun importKeystoreFile_preservesTheKeystoreItWouldHaveReplaced() = runBlocking {
        val displaced = ByteArray(64) { 0x6D }
        val live = File(keystoreDir, "work.pfx").apply { writeBytes(displaced) }
        val incoming = File(localDir, "work.pfx").apply { writeBytes(ByteArray(48) { 0x7E }) }

        assertIs<Outcome.Success<Unit>>(repository.importKeystoreFile(incoming.absolutePath))

        assertContentEquals(ByteArray(48) { 0x7E }, live.readBytes(), "the imported keystore is live")
        val preserved = DirectoryBundler.preservedCopies(keystoreDir)
        assertEquals(1, preserved.size, "exactly one version was displaced")
        assertContentEquals(
            displaced,
            preserved.single().readBytes(),
            "and the keystore it replaced was kept, not destroyed",
        )
    }

    /** Importing a keystore that IS the destination leaves it alone — see the PGP twin. */
    @Test
    fun importKeystoreFile_importingTheLiveKeystoreItselfIsANoOp() = runBlocking {
        val bytes = ByteArray(64) { 0x3B }
        val live = File(keystoreDir, "self.pfx").apply { writeBytes(bytes) }

        repository.importKeystoreFile(live.absolutePath)

        assertTrue(live.isFile, "the keystore the user pointed at must still be there")
        assertContentEquals(bytes, live.readBytes(), "and unchanged")
    }

    /**
     * Every file sync refuses is refused on import too, not just the identity store.
     *
     * The device keyring, the PQ key files and the portable-recovery material are this device's
     * identity. Importing over one leaves the master key unopenable, and because none of them appear
     * in any listing the import looks like it did nothing at all. Since import began preserving what
     * it replaces, it was worse than an overwrite: `restorePreserved` refuses excluded names on the
     * premise that an excluded file is never displaced, so the copy was stranded where only export
     * could reach it.
     */
    @Test
    fun importKeystoreFile_refusesEveryFileSyncExcludes() = runBlocking {
        listOf(
            DirectoryBundler.KEYRING_FILE_NAME,
            DirectoryBundler.HYBRID_KEY_FILE_NAME,
            DirectoryBundler.ML_DSA_KEY_FILE_NAME,
            DirectoryBundler.portableRecoveryP12Name("alice"),
        ).forEach { name ->
            val live = File(keystoreDir, name).apply { writeBytes(ByteArray(32) { 0x11 }) }
            val incoming = File(localDir, name).apply { writeBytes(ByteArray(16) { 0x22 }) }

            assertIs<Outcome.Error>(
                repository.importKeystoreFile(incoming.absolutePath),
                "\"$name\" is device identity and must not be importable",
            )
            assertContentEquals(ByteArray(32) { 0x11 }, live.readBytes(), "and $name must be untouched")
        }
    }

    /**
     * Import keeps the source's own filename, so a file called `<user>.pfx` used to land on the
     * identity store and be copied over it with `REPLACE_EXISTING`.
     *
     * Same refusal, same reason. This is the door the plan left open when it deferred
     * "local import can destroy what sync no longer can" — for this one file, it no longer can.
     */
    @Test
    fun importKeystoreFile_refusesToLandOnTheIdentityStore() = runBlocking {
        val identityStore = File(keystoreDir, "alice.pfx")
        val identityBytes = ByteArray(64) { 0x7F }
        identityStore.writeBytes(identityBytes)
        val incoming = File(localDir, "alice.pfx").apply { writeBytes(ByteArray(32) { 0x2A }) }

        val outcome = repository.importKeystoreFile(incoming.absolutePath)

        assertIs<Outcome.Error>(outcome, "importing a file named after the identity store must fail")
        assertContentEquals(
            identityBytes,
            identityStore.readBytes(),
            "and must leave the identity store exactly as it was",
        )
    }

    @Test
    fun loadKeystore_reportsAKeystoreTheDirectoryNoLongerListsAsAbsent() = runBlocking {
        loadAliases()
        assertTrue(File(keystoreDir, keystoreName).delete())

        assertEquals(
            KeystoreLookup.Absent,
            repository.loadKeystore(keystoreDir.absolutePath, keystoreName),
        )
        assertStoreUnloaded()
    }

    /** A directory that was never created lists null too, and that one really is "nothing there". */
    @Test
    fun loadKeystore_reportsAMissingKeystoreDirectoryAsAbsent() = runBlocking {
        assertTrue(keystoreDir.deleteRecursively())

        assertEquals(
            KeystoreLookup.Absent,
            repository.loadKeystore(keystoreDir.absolutePath, keystoreName),
        )
    }

    /**
     * `listFiles` answers null for a directory it cannot open just as it does for one that is not
     * there, and this repo has measured that happening — 530 null listings in three seconds from an
     * untraversable directory, in the sequence 1c1829d replaced. Folding it into "the keystore is
     * gone" is what would pop a user off a screen whose keystore is still on disk.
     */
    @Test
    fun loadKeystore_reportsAnUnreadableDirectoryAsUnavailableRatherThanAbsent() = runBlocking {
        loadAliases()
        keystoreDir.setReadable(false, false)
        try {
            // A host that runs the tests as root will not honour the mode; nothing to assert there.
            if (keystoreDir.listFiles() != null) return@runBlocking

            assertEquals(
                KeystoreLookup.Unavailable,
                repository.loadKeystore(keystoreDir.absolutePath, keystoreName),
            )
            assertEquals(KeystoreKeyAlgorithm.RSA, loadedKey(rsaAlias).keyAlgorithm)
        } finally {
            keystoreDir.setReadable(true, true)
        }
    }

    private val outputDir: File get() = File(localDir, Platform.CRYPT_OUTPUT_DIR)

    private fun outputNames(message: String? = null): List<String> =
        if (outputDir.exists()) assertNotNull(outputDir.list(), message).toList() else emptyList()

    private fun encryptRequest(source: File) = EncryptAndSignFile.Request(
        keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt", source.absolutePath,
    )

    private fun decryptRequest(source: File, signature: String) = DecryptAndVerifyFile.Request(
        keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword, "salt", source.absolutePath, signature,
    )

    private suspend fun encryptedInput(source: File = File(localDir, "message.bin")): File {
        val envelope = Base64.getDecoder().decode(encryptRsa("private text"))
        return source.apply { writeBytes(envelope) }
    }

    private class RsaOperation(val name: String, val run: suspend (storeName: String) -> Outcome<*>)

    private suspend fun forEachRsaOperation(test: suspend (RsaOperation) -> Unit) {
        loadAliases()
        val path = keystoreDir.absolutePath
        val source = File(signatureInputPath())
        val text = source.readText()
        val ciphertext = encryptRsa(text)
        val signature = signRsaFile(source.absolutePath)
        val encrypted = encryptedInput()
        val fileSignature = signRsaFile(encrypted.absolutePath)
        val operations = listOf(
            RsaOperation("encryptText") { repository.encryptText(path, it, rsaAlias, "", "salt", text) },
            RsaOperation("encryptFile") { repository.encryptFile(path, it, rsaAlias, "", "salt", source.absolutePath) },
            RsaOperation("decryptText") { repository.decryptText(path, it, rsaAlias, rsaPassword, "salt", ciphertext) },
            RsaOperation("decryptFile") {
                repository.decryptFile(path, it, rsaAlias, rsaPassword, "salt", encrypted.absolutePath)
            },
            RsaOperation("signText") { repository.signText(path, it, rsaAlias, text, rsaPassword) },
            RsaOperation("signFile") { repository.signFile(source.absolutePath, path, it, rsaAlias, rsaPassword) },
            RsaOperation("verifySignature") { repository.verifySignature(path, it, rsaAlias, text, signature) },
            RsaOperation("verifySignatureFile") {
                repository.verifySignatureFile(path, it, rsaAlias, encrypted.absolutePath, fileSignature)
            },
            RsaOperation("encryptAndSignFile") {
                repository.encryptAndSignFile(encryptRequest(source).copy(keystoreName = it))
            },
            RsaOperation("decryptAndVerifyFile") {
                repository.decryptAndVerifyFile(decryptRequest(encrypted, fileSignature).copy(keystoreName = it))
            },
        )

        // Each rejection can close the store. Reload it and report every operation that failed.
        val failures = mutableListOf<String>()
        for (operation in operations) {
            loadAliases(message = operation.name)
            try {
                test(operation)
            } catch (failure: AssertionError) {
                failures.add(failure.message ?: operation.name)
            }
        }
        assertTrue(failures.isEmpty(), failures.joinToString("\n"))
    }

    private suspend fun assertChangedStoreRejected(change: (File) -> Unit) {
        val file = File(keystoreDir, keystoreName)
        val original = file.readBytes()
        forEachRsaOperation { operation ->
            change(file)
            try {
                assertOperationRejected(operation, keystoreName)
                assertStoreUnloaded(operation.name)
            } finally {
                file.writeBytes(original)
            }
        }
    }

    private suspend fun assertOperationRejected(operation: RsaOperation, requestedName: String) {
        val before = outputNames(operation.name).toSet()
        val result = operation.run(requestedName)
        assertEquals(before, outputNames(operation.name).toSet(), operation.name)
        val error = assertIs<Outcome.Error>(result, operation.name)
        assertEquals(KeystoreFailure.NotFound, error.cause, operation.name)
        assertEquals(
            "Could not read this key. Go back to the keystore list and open this keystore again.",
            error.message,
            operation.name,
        )
    }

    private fun editFixtureStore(edit: (KeyStore) -> Unit) {
        val store = JvmKeyStoreClient().getKeyStoreInfo(
            Keystore(keystoreDir.absolutePath, keystoreName, keystorePassword),
        ).getOrThrow()
        BouncyCastleRegistry.demoted {
            edit(store)
            File(keystoreDir, keystoreName).outputStream().use { store.store(it, keystorePassword.toCharArray()) }
        }
    }

    private fun copyStore() = File(keystoreDir, keystoreName).copyTo(File(keystoreDir, "other.pfx"))

    private fun replacementStore(initialKey: KeystoreKey? = null): File {
        val replacement = JvmKeyStoreClient().createKeyStore(
            KeyStoreType.PKCS12, keystoreDir.absolutePath, "replacement.pfx", keystorePassword, initialKey,
        ).getOrThrow()
        return File(replacement.path, replacement.name)
    }

    private fun replaceStore() {
        Files.move(
            replacementStore().toPath(),
            File(keystoreDir, keystoreName).toPath(),
            StandardCopyOption.REPLACE_EXISTING,
        )
    }

    private fun afterStoreRead(action: (Keystore) -> Unit) {
        val delegate = JvmKeyStoreClient()
        repository = repositoryWith(object : KeystoreClient by delegate {
            override fun getKeyStoreInfo(keystore: Keystore): Result<KeyStore> =
                delegate.getKeyStoreInfo(keystore).onSuccess { action(keystore) }
        })
    }

    private suspend fun loadAliases(name: String = keystoreName, message: String? = null): List<KeystoreKey> {
        assertIs<KeystoreLookup.Found>(repository.loadKeystore(keystoreDir.absolutePath, name), message)
        return assertIs<Outcome.Success<List<KeystoreKey>>>(
            repository.getAliases(keystoreDir.absolutePath, name, keystorePassword),
            message,
        ).value
    }

    private suspend fun loadedKey(alias: String) =
        assertNotNull(repository.getKeystoreKey(keystoreDir.absolutePath, keystoreName, alias))

    private suspend fun assertStoreUnloaded(message: String? = null, noSession: Boolean = false) {
        // Inspect the caches first because both operations and lookups can close a changed store.
        keyCaches.forEach { assertNull(it.keyStore, message) }
        val result = repository.signText(keystoreDir.absolutePath, keystoreName, rsaAlias, "plain text", rsaPassword)
        val expected = if (noSession) KeystoreFailure.NoSession else KeystoreFailure.NotFound
        assertEquals(expected, assertIs<Outcome.Error>(result, message).cause, message)
        assertNull(repository.getKeystoreKey(keystoreDir.absolutePath, keystoreName, rsaAlias), message)
    }

    private suspend fun encryptRsa(plaintext: String): String =
        assertIs<Outcome.Success<ai.passman.domain.crypto.model.EncryptedData>>(
            repository.encryptText(keystoreDir.absolutePath, keystoreName, rsaAlias, "", "salt", plaintext),
        ).value.ciphertextOrPath

    private fun assertWrongLengthRejected(result: Outcome<Boolean>) {
        // Providers can reject a short signature by returning false or throwing SignatureException.
        when (result) {
            is Outcome.Error -> assertEquals(KeystoreFailure.MalformedSignature, result.cause)
            is Outcome.Success -> assertFalse(result.value)
        }
    }

    private suspend fun assertRsaTextRoundTrip(
        message: String? = null,
        signingPath: String = keystoreDir.absolutePath,
    ) {
        val signature = assertIs<Outcome.Success<String>>(
            repository.signText(signingPath, keystoreName, rsaAlias, "plain text", rsaPassword),
            message,
        ).value
        val verified = repository.verifySignature(
            keystoreDir.absolutePath, keystoreName, rsaAlias, "plain text", signature,
        )
        assertEquals(Outcome.Success(true), verified, message)
    }

    private fun signatureInputPath(): String = File(localDir, "notes.txt").apply { writeText("plain text") }.absolutePath

    private suspend fun signRsaFile(path: String): String =
        assertIs<Outcome.Success<String>>(
            repository.signFile(path, keystoreDir.absolutePath, keystoreName, rsaAlias, rsaPassword),
        ).value

    private suspend fun assertRsaFileRoundTrip(path: String) {
        val signature = signRsaFile(path)
        val verified = repository.verifySignatureFile(keystoreDir.absolutePath, keystoreName, rsaAlias, path, signature)
        assertEquals(Outcome.Success(true), verified)
    }

    private fun assertIncorrectKeyPassword(alias: String, outcome: Outcome<*>) {
        val error = assertIs<Outcome.Error>(outcome)
        assertEquals("Incorrect key password for '$alias'", error.message)
    }
}
