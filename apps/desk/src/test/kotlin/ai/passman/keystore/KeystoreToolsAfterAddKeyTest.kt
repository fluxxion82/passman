package ai.passman.keystore

import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.DefaultContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.keystore.AddKeystoreKey
import ai.passman.domain.keystore.CreateKeyStore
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
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.transfer.KeystoreTransferService
import ai.passman.repo.Platform
import ai.passman.repo.di.jvmRepoModule
import ai.passman.repo.di.toolsModule
import ai.passman.viewmodel.base.BaseViewModel
import ai.passman.viewmodel.keystore.crypt.KeystoreCryptViewModel
import ai.passman.viewmodel.keystore.details.KeystoreDetailsViewModel
import io.mockk.coEvery
import io.mockk.mockk
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.dsl.module

// The desktop app gets the AndroidX ViewModel superclass only at runtime.
@Suppress("MISSING_DEPENDENCY_SUPERCLASS")
class KeystoreToolsAfterAddKeyTest {
    private val password = "keystore-password"
    private val rsaAlias = "rsa-key"
    private val contexts = DefaultContextFacade()
    private val events = InMemoryKeystoreEventPersistence(contexts)
    private val viewModelJobs = mutableListOf<Job>()
    private lateinit var localDir: File
    private lateinit var repository: KeystoreRepository
    private lateinit var store: KeyStoreInfo

    @BeforeTest
    fun setUp() = runBlocking {
        localDir = Files.createTempDirectory("keystore-tools").toFile()
        val platform = object : Platform() {
            override fun getLocalPath(): String = localDir.absolutePath
        }
        val preferences = mockk<UserPreferences> {
            coEvery { getUser() } returns AppUser.LoggedIn("alice", Password("hash", "salt"))
        }
        val koin = startKoin {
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
        }.koin
        repository = koin.get()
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

    @AfterTest
    fun tearDown() {
        runBlocking { viewModelJobs.forEach { it.cancelAndJoin() } }
        stopKoin()
        localDir.deleteRecursively()
    }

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
        val getKeystore = GetKeystore(repository, events)
        val details = KeystoreDetailsViewModel(
            keystorePath = store.path,
            keystoreName = store.name,
            getKeystore = getKeystore,
            getKeystoreAliases = GetKeystoreAliases(repository),
            deleteKeystore = mockk(relaxed = true),
            deleteKeystoreKey = mockk(relaxed = true),
            shareFile = mockk(relaxed = true),
        )
        trackScope(details)
        details.onPasswordChanged(password)
        withTimeout(60_000) { details.keyStorePassword.first { it == password } }
        details.onPasswordEntered()
        val alias = withTimeout(60_000) { details.keyAliasList.first { it.isNotEmpty() } }.single().keyAlias
        assertEquals(rsaAlias, alias)

        val request = GetKeystore.GetKeystoreRequest(store.path, store.name)
        assertIs<KeystoreLookup.Found>(withTimeout(60_000) { getKeystore(request).first() })
        return alias
    }

    private suspend fun openTools(alias: String): KeystoreCryptViewModel {
        val tools = KeystoreCryptViewModel(
            keystorePath = store.path,
            keystoreName = store.name,
            keyAlias = alias,
            initialAction = CryptAction.ENCRYPT,
            initialFileTarget = false,
            getKeystoreKey = GetKeystoreKey(repository),
            encrypt = mockk(relaxed = true),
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

    private fun assertRsaTools(tools: KeystoreCryptViewModel) {
        assertEquals(KeystoreKeyAlgorithm.RSA, tools.keystoreKeyAlgorithm.value)
        assertEquals(CryptAction.entries.toSet(), tools.availableActions.value.toSet())
        assertFalse(tools.isError.value)
        assertNull(tools.errorMessage.value)
    }

    private fun trackScope(viewModel: BaseViewModel): Job {
        // Lifecycle is a runtime dependency of the desktop app. Use its public viewModelScope getter.
        val getter = Class.forName("androidx.lifecycle.ViewModelKt")
            .getMethod("getViewModelScope", Class.forName("androidx.lifecycle.ViewModel"))
        val scope = getter.invoke(null, viewModel) as CoroutineScope
        return scope.coroutineContext.job.also { viewModelJobs.add(it) }
    }
}
