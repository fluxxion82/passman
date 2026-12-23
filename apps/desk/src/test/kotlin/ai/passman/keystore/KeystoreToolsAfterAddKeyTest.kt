package ai.passman.keystore

import ai.passman.crypto.vault.VaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.DefaultContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.keystore.AddKeystoreKey
import ai.passman.domain.keystore.ClearCryptoKeys
import ai.passman.domain.keystore.CreateKeyStore
import ai.passman.domain.keystore.Encrypt
import ai.passman.domain.keystore.GetKeystore
import ai.passman.domain.keystore.GetKeystoreAliases
import ai.passman.domain.keystore.GetKeystoreKey
import ai.passman.domain.keystore.exception.KeystoreFailure
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.keystore.persistence.InMemoryKeystoreEventPersistence
import ai.passman.domain.keystore.repository.KeystoreRepository
import ai.passman.domain.user.LogoutUser
import ai.passman.domain.user.lock.EndLostSession
import ai.passman.domain.user.lock.InMemorySessionLockPersistence
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.persistences.InMemoryUserEventsPersistence
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.domain.user.repository.UserRepository
import ai.passman.platform.transfer.KeystoreTransferService
import ai.passman.repo.Platform
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import ai.passman.repo.di.jvmRepoModule
import ai.passman.repo.di.toolsModule
import ai.passman.viewmodel.base.BaseViewModel
import ai.passman.viewmodel.keystore.crypt.KeystoreCryptViewModel
import ai.passman.viewmodel.keystore.details.KeystoreDetailsViewModel
import androidx.lifecycle.viewModelScope
import io.mockk.coEvery
import io.mockk.mockk
import java.io.File
import java.nio.file.Files
import java.util.UUID
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.core.scope.Scope
import org.koin.dsl.module
import org.koin.mp.KoinPlatform

// The desktop app gets the AndroidX ViewModel superclass only at runtime.
abstract class KeystoreDetailsTestFixture {
    protected val password = "keystore-password"
    protected val rsaAlias = "rsa-key"
    protected val contexts = DefaultContextFacade()
    protected val events = InMemoryKeystoreEventPersistence(contexts)
    private val viewModelJobs = mutableListOf<Job>()
    private lateinit var localDir: File
    protected lateinit var preferences: UserPreferences
    protected lateinit var sessionScope: Scope
    protected lateinit var repository: KeystoreRepository
    protected lateinit var store: KeyStoreInfo

    protected val userEvents = InMemoryUserEventsPersistence(contexts)
    protected val locks = InMemorySessionLockPersistence()
    protected val lockCount = MutableStateFlow(0)
    protected val users = mockk<UserRepository> {
        coEvery { logout() } coAnswers {
            KoinPlatform.getKoin().getScopeOrNull("session-${preferences.getSessionId()}")?.close()
            Unit
        }
    }
    protected val logoutUser by lazy {
        val clearKeys = ClearCryptoKeys(repository, mockk(relaxed = true), mockk(relaxed = true))
        LogoutUser(preferences, clearKeys, users, userEvents)
    }
    private val endLostSession by lazy { EndLostSession(userEvents, preferences, logoutUser, locks) }
    protected lateinit var lastDetails: KeystoreDetailsViewModel

    @BeforeTest
    fun setUp() = runBlocking {
        localDir = Files.createTempDirectory("keystore-tools").toFile()
        val platform = object : Platform() {
            override fun getLocalPath(): String = localDir.absolutePath
        }
        var sessionId = "keystore-tools"
        preferences = mockk<UserPreferences> {
            coEvery { getUser() } returns AppUser.LoggedIn("alice", Password("hash", "salt"))
            coEvery { getSessionId() } answers { sessionId }
            coEvery { clear() } answers { sessionId = UUID.randomUUID().toString() }
        }
        startKoin {
            modules(
                toolsModule,
                jvmRepoModule,
                module {
                    single<Platform> { platform }
                    single<UserPreferences> { preferences }
                    single<CoroutinesContextFacade> { contexts }
                    single<KeystoreTransferService> { mockk() }
                },
            )
        }
        startSession()
        repository = KoinPlatform.getKoin().get()
        viewModelJobs.add(locks.events().onEach { lockCount.value++ }.launchIn(CoroutineScope(Dispatchers.Unconfined)))
        val request = CreateKeyStore.CreateRequest(
            keystoreName = "test",
            keystorePassword = password,
            keyAlgorithm = KeystoreKeyAlgorithm.RSA,
            keyAlias = rsaAlias,
            aliasPassword = password,
            keystoreType = KeyStoreType.PKCS12,
        )
        store = assertIs<Outcome.Success<KeyStoreInfo>>(repository.createKeyStore(request)).value
    }

    protected suspend fun startSession() {
        sessionScope = KoinPlatform.getKoin().createScope("session-${preferences.getSessionId()}", named("sessionScope"))
        val created = sessionScope.get<VaultCipher>().createSession("desktop-test")
        sessionScope.get<VaultSession>(named(VAULT_SESSION_HANDLE)).bind(created.sessionKey)
    }

    @AfterTest
    fun tearDown() {
        runBlocking { viewModelJobs.forEach { it.cancelAndJoin() } }
        stopKoin()
        localDir.deleteRecursively()
    }

    protected fun trackScope(viewModel: BaseViewModel): Job {
        return viewModel.viewModelScope.coroutineContext.job.also { viewModelJobs.add(it) }
    }

    protected suspend fun enterDetailsPassword(aliasesRepository: KeystoreRepository): KeystoreDetailsViewModel {
        val details = KeystoreDetailsViewModel(
            keystorePath = store.path,
            keystoreName = store.name,
            getKeystore = GetKeystore(repository, events),
            getKeystoreAliases = GetKeystoreAliases(aliasesRepository),
            endLostSession = endLostSession,
            deleteKeystore = mockk(relaxed = true),
            deleteKeystoreKey = mockk(relaxed = true),
            shareFile = mockk(relaxed = true),
        )
        lastDetails = details
        trackScope(details)
        details.onPasswordChanged(password)
        withTimeout(60_000) { details.keyStoreName.first { it == store.name } }
        withTimeout(60_000) { details.keyStorePassword.first { it == password } }
        details.onPasswordEntered()
        return details
    }

    protected suspend fun openTools(alias: String): KeystoreCryptViewModel {
        val tools = KeystoreCryptViewModel(
            keystorePath = store.path,
            keystoreName = store.name,
            keyAlias = alias,
            initialAction = CryptAction.ENCRYPT,
            initialFileTarget = false,
            getKeystoreKey = GetKeystoreKey(repository),
            getKeystore = GetKeystore(repository, events),
            endLostSession = endLostSession,
            encrypt = Encrypt(repository),
            decrypt = mockk(relaxed = true),
            sign = mockk(relaxed = true),
            verifySignatureKeystore = mockk(relaxed = true),
            encryptAndSignFile = mockk(relaxed = true),
            decryptAndVerifyFile = mockk(relaxed = true),
            copyToClipboard = mockk(relaxed = true),
            shareFile = mockk(relaxed = true),
        )
        // A cache miss can leave every flow at its initial value. Wait for the lookup itself.
        val job = trackScope(tools)
        withTimeout(60_000) { job.children.toList().joinAll() }
        return tools
    }

    protected suspend fun unlockDetails(aliasesRepository: KeystoreRepository = repository): String {
        val details = enterDetailsPassword(aliasesRepository)
        val alias = withTimeout(60_000) { details.keyAliasList.first { it.isNotEmpty() } }.single().keyAlias
        assertEquals(rsaAlias, alias)
        return alias
    }
}

class KeystoreToolsAfterAddKeyTest : KeystoreDetailsTestFixture() {
    @Test
    fun toolsKeepRsaActionsAfterRejectedAliasAddition() = runBlocking {
        val alias = openAddKeyFromDetails()
        val addKey = AddKeystoreKey(repository, events)
        val result = addKey(
            AddKeystoreKey.UpdateKeystoreRequest(
                keystorePath = store.path,
                keystoreName = store.name,
                keystorePassword = password,
                newKeyAlias = alias,
                newKeyPassword = password,
                newKeyAlgo = KeystoreKeyAlgorithm.RSA,
            ),
        )
        assertEquals(KeystoreFailure.AliasAlreadyExists, assertIs<Outcome.Error>(result).cause)

        assertRsaTools(openTools(alias))
    }

    @Test
    fun toolsKeepRsaActionsAfterAbandoningAddKey() = runBlocking {
        val alias = openAddKeyFromDetails()

        assertRsaTools(openTools(alias))
    }

    @Test
    fun toolsRejectTextEncryptionAfterKeystoreFileIsDeleted() = runBlocking {
        val tools = openTools(unlockDetails())
        assertRsaTools(tools)
        tools.onInputTextChanged("plain text")
        assertTrue(File(store.path, store.name).delete())

        tools.onActionClick()
        withTimeout(60_000) { tools.isLoading.first { !it } }

        assertEquals("", tools.outputData.value)
        assertTrue(tools.isError.value)
        assertEquals(
            "Could not read this key. Go back to the keystore list and open this keystore again.",
            tools.errorMessage.value,
        )
    }

    @Test
    fun toolsExplainMissingKeyEvenAfterPasswordEdit() = runBlocking {
        val tools = openTools(rsaAlias)
        assertTrue(tools.availableActions.value.isEmpty())
        assertTrue(tools.isError.value)
        val message = tools.errorMessage.value
        assertFalse(message.isNullOrBlank())

        tools.onPasswordChanged("x")

        assertTrue(tools.availableActions.value.isEmpty())
        assertTrue(tools.isError.value)
        assertEquals(message, tools.errorMessage.value)
    }

    private suspend fun openAddKeyFromDetails(): String {
        val alias = unlockDetails()
        val getKeystore = GetKeystore(repository, events)
        val request = GetKeystore.GetKeystoreRequest(store.path, store.name)
        assertIs<KeystoreLookup.Found>(withTimeout(60_000) { getKeystore(request).first() })
        return alias
    }

    private fun assertRsaTools(tools: KeystoreCryptViewModel) {
        assertEquals(KeystoreKeyAlgorithm.RSA, tools.keystoreKeyAlgorithm.value)
        assertEquals(CryptAction.entries.toSet(), tools.availableActions.value.toSet())
        assertFalse(tools.isError.value)
        assertNull(tools.errorMessage.value)
    }
}
