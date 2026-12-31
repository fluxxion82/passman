package ai.passman.screens.ui

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.keystore.AddKeystoreKey
import ai.passman.domain.keystore.CreateKeyStore as CreateStore
import ai.passman.domain.keystore.GetKeystore
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.password.AddPassword
import ai.passman.domain.pgp.CreatePgpKeyPair
import ai.passman.domain.user.LoginAttemptThrottle
import ai.passman.domain.user.lock.InMemorySessionLockPersistence
import ai.passman.domain.user.lock.ObserveSessionLock
import ai.passman.domain.user.lock.RecordUserActivity
import ai.passman.domain.user.lock.UserActivityClock
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.BiometricUnlockState
import ai.passman.viewmodel.credential.CredentialPrompt
import ai.passman.viewmodel.home.HomeViewModel
import ai.passman.viewmodel.keystore.KeystoreHomeViewModel
import ai.passman.viewmodel.keystore.create.AddKeystoreKeyViewModel
import ai.passman.viewmodel.keystore.create.CreateKeyStoreViewModel
import ai.passman.viewmodel.keystore.details.KeystoreDetailsViewModel
import ai.passman.viewmodel.lock.SessionLockViewModel
import ai.passman.viewmodel.login.LoginViewModel
import ai.passman.viewmodel.passphrase.PasswordHomeViewModel
import ai.passman.viewmodel.passphrase.PasswordViewModel
import ai.passman.viewmodel.pgp.PgpHomeViewModel
import ai.passman.viewmodel.pgp.keys.PgpAddKeyViewModel
import ai.passman.viewmodel.splash.SplashViewModel
import ai.passman.viewvo.home.HomeSection
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.runtime.saveable.SaveableStateRegistry
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.compose.ui.test.waitUntilExactlyOneExists
import androidx.compose.ui.text.input.TextFieldValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.savedstate.SavedState
import androidx.savedstate.read
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.koin.compose.KoinIsolatedContext
import org.koin.core.module.dsl.viewModel
import org.koin.dsl.koinApplication
import org.koin.dsl.module

private const val WAIT_TIMEOUT_MILLIS = 10_000L
private const val ROOT_MARKER = "root-saveable-marker"
private const val STORE_PASSWORD = "existing-store-password"

@OptIn(ExperimentalTestApi::class, ExperimentalFoundationApi::class, InternalCoroutinesApi::class)
class PassManIdleLockCredentialTest {
    private enum class Point(val form: String, val writesBeforeRelease: Int = 0) {
        Pgp("Create new key pair."),
        Store("Keystore name"),
        Alias("Add a key to release.pfx."),
        StoreInsertion("Keystore name", 1),
    }

    private val persistence = InMemorySessionLockPersistence()
    private val registry = SaveableStateRegistry(restoredValues = null) { true }
    private val store = KeyStoreInfo("nested-route-marker", "release.pfx", "", emptyList(), KeyStoreType.PKCS12)
    private val instances = mutableListOf<ViewModel>()
    private val creationViewModel get() = instances.filterIsInstance<PasswordViewModel>().single()
    private val creations = mutableListOf<List<String?>>()
    private val entries = mutableListOf<AddPassword.EntryData>()
    private val entered = CompletableDeferred<Unit>()
    private val release = CompletableDeferred<Unit>()
    private val returned = CompletableDeferred<Unit>()
    private lateinit var submission: Job
    private lateinit var scope: CoroutineScope

    @Test
    fun `idle lock after PGP publication prevents saving the key password`() = checkSubmission(Point.Pgp, lock = true)

    @Test
    fun `without lock PGP publication saves the key password`() = checkSubmission(Point.Pgp, lock = false)

    @Test
    fun `idle lock after keystore publication prevents both saves`() = checkSubmission(Point.Store, lock = true)

    @Test
    fun `without lock keystore publication saves both passwords`() = checkSubmission(Point.Store, lock = false)

    @Test
    fun `idle lock after alias publication prevents saving the alias password`() = checkSubmission(Point.Alias, lock = true)

    @Test
    fun `without lock alias publication saves the alias password`() = checkSubmission(Point.Alias, lock = false)

    @Test
    fun `idle lock during the store insertion prevents the alias insertion`() =
        checkSubmission(Point.StoreInsertion, lock = true)

    @Test
    fun `without lock the alias insertion follows the store insertion`() =
        checkSubmission(Point.StoreInsertion, lock = false)

    @Test
    fun `saved state walk finds rememberSaveable and the nested keystore route argument`() = withForm(Point.Alias) {
        runOnIdle {
            val saved = registry.performSave()
            assertTrue(saved.containsText(ROOT_MARKER))
            // Home's rememberNavController saves the nested back stack, including the keystore path.
            assertTrue(saved.containsText(store.path))
            class Unknown(val text: String)
            assertFailsWith<AssertionError> { listOf(Unknown(ROOT_MARKER)).containsText(ROOT_MARKER) }
        }
    }

    private fun checkSubmission(point: Point, lock: Boolean) = withForm(point) {
        val vm = runOnIdle { creationViewModel }
        val job = runOnIdle { vm.viewModelScope.coroutineContext.job }
        val generated = submitGenerated(vm)
        val secrets = if (point == Point.Alias) generated + STORE_PASSWORD else generated
        waitUntil(timeoutMillis = WAIT_TIMEOUT_MILLIS) { entered.isCompleted }
        waitForText(point.form)
        runOnIdle {
            assertTrue(creationViewModel === vm)
            assertTrue(job.isActive && submission.isActive)
            assertTrue(!release.isCompleted && !returned.isCompleted)
            assertTrue(vm.password.value.isNotEmpty())
            assertTrue(creations.single() == generated, "Creation must use the acknowledged passwords")
            assertWrites(point.writesBeforeRelease, generated)
        }
        secrets.forEach { assertTrue(containsCredential(it), "The form must expose its input to the semantics check") }

        if (lock) {
            val originalLogin = runOnIdle { instances.filterIsInstance<LoginViewModel>().single() }
            runOnIdle { scope.launch { persistence.update() } }
            waitForText("Username")
            assertLogin(point)
            runOnIdle {
                assertTrue(job.isCancelled, "Lock must clear the creation view model")
                // Nothing from the session may outlive it: only the lock itself and the new Login remain.
                val survivors = instances.filter { it.viewModelScope.coroutineContext.job.isActive }
                assertEquals(
                    listOf("SessionLockViewModel", "LoginViewModel"),
                    survivors.map { it::class.simpleName },
                    "View models still active after the lock",
                )
                val newLogin = survivors.filterIsInstance<LoginViewModel>().single()
                assertTrue(!originalLogin.viewModelScope.coroutineContext.job.isActive)
                assertTrue(newLogin !== originalLogin && newLogin.password.isEmpty())
                assertTrue(!submission.isCompleted && !returned.isCompleted)
                assertWrites(point.writesBeforeRelease, generated)
            }
            assertCleared(vm, secrets)
        }

        release.complete(Unit)
        waitUntil(timeoutMillis = WAIT_TIMEOUT_MILLIS) { submission.isCompleted && (!lock || job.isCompleted) }
        runOnIdle {
            assertTrue(returned.isCompleted, "The suspended call must return successfully")
            assertEquals(1, creations.size)
            assertWrites(if (lock) point.writesBeforeRelease else generated.size, generated)
        }
        if (lock) {
            assertCleared(vm, secrets)
            onNodeWithContentDescription("back").performSemanticsAction(SemanticsActions.OnClick)
            assertLogin(point)
            runOnIdle { assertTrue(creationViewModel === vm) }
        }
    }

    private fun assertWrites(count: Int, generated: List<String>) {
        assertEquals(count, entries.size)
        assertTrue(entries.map { it.password } == generated.take(count), "Unexpected credentials or insertion order")
        if (generated.size == 2 && count > 0) {
            assertTrue(entries.first().entryName == store.name)
            if (count == 2) assertTrue(entries.last().entryName == "${store.name}: signing")
        }
    }

    private fun ComposeUiTest.assertLogin(point: Point) {
        mainClock.advanceTimeByFrame()
        waitForIdle()
        onNodeWithText("Username").assertIsDisplayed()
        onNodeWithText("Login").assertIsDisplayed()
        onNodeWithText(point.form).assertDoesNotExist()
    }

    private fun ComposeUiTest.assertCleared(vm: PasswordViewModel, secrets: List<String>) {
        runOnIdle {
            assertTrue(vm.password.value.isEmpty())
            when (vm) {
                is PgpAddKeyViewModel -> assertTrue(vm.credentialPrompt.value == null)
                is CreateKeyStoreViewModel -> {
                    assertTrue(vm.keystorePassword.value.isEmpty() && vm.aliasPassword.value.isEmpty())
                    assertTrue(vm.credentialPrompt.value == null)
                }
                is AddKeystoreKeyViewModel -> {
                    assertTrue(vm.keystorePassword.value.isEmpty() && vm.keyPassword.value.isEmpty())
                    assertTrue(vm.credentialPrompt.value == null)
                }
                else -> error("Unexpected creation view model")
            }
            val saved = registry.performSave()
            assertTrue(saved.containsText(ROOT_MARKER))
            assertTrue(secrets.none { saved.containsText(it) }, "Credential in saved state after lock")
        }
        assertTrue(secrets.none { containsCredential(it) }, "Credential in semantics after lock")
    }

    private fun Any?.containsText(value: String): Boolean = when (this) {
        is CharSequence -> contains(value)
        is CharArray -> concatToString().contains(value)
        is ByteArray -> decodeToString().contains(value)
        is TextFieldValue -> text.contains(value)
        is SavedState -> read { toMap() }.containsText(value)
        is State<*> -> this.value.containsText(value)
        is Map<*, *> -> any { (key, item) -> key.containsText(value) || item.containsText(value) }
        is Iterable<*> -> any { it.containsText(value) }
        is Array<*> -> any { it.containsText(value) }
        null, is Number, is Boolean, is Char, is Enum<*>, is Unit -> false
        is ShortArray, is IntArray, is LongArray, is FloatArray, is DoubleArray, is BooleanArray -> false
        else -> fail("Unhandled saved state type ${this.javaClass.name}")
    }

    private fun ComposeUiTest.containsCredential(value: String): Boolean {
        val matcher = SemanticsMatcher("contains a credential") { node ->
            node.config.getOrNull(SemanticsProperties.Text)?.any { value in it.text } == true ||
                node.config.getOrNull(SemanticsProperties.EditableText)?.text?.contains(value) == true ||
                node.config.getOrNull(SemanticsProperties.InputText)?.text?.contains(value) == true
        }
        return onAllNodes(matcher, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() ||
            onAllNodes(matcher).fetchSemanticsNodes().isNotEmpty()
    }

    private fun ComposeUiTest.submitGenerated(vm: PasswordViewModel): List<String> {
        runOnIdle {
            when (vm) {
                is PgpAddKeyViewModel -> {
                    vm.onNameChange("Ada")
                    vm.onEmailChange("ada@example.com")
                    vm.onSavePasswordClicked(true)
                    vm.onReGenPass()
                }
                is CreateKeyStoreViewModel -> {
                    vm.onKeystoreNameChanged(store.name)
                    vm.onKeyAliasChanged("signing")
                    vm.onSaveStorePasswordClicked(true)
                    vm.onSaveKeyPasswordClicked(true)
                    vm.onReGenStorePass()
                    vm.onReGenKeyPass()
                }
                is AddKeystoreKeyViewModel -> {
                    vm.onKeystorePasswordChanged(STORE_PASSWORD)
                    vm.onKeyAliasChanged("signing")
                    vm.onSavePasswordClicked(true)
                    vm.onReGenPass()
                }
            }
        }
        waitUntil(timeoutMillis = WAIT_TIMEOUT_MILLIS) {
            vm.password.value.isNotEmpty() && (vm !is CreateKeyStoreViewModel || vm.aliasPassword.value.isNotEmpty())
        }
        val generated = runOnIdle {
            val passwords: List<String>
            val prompt = when (vm) {
                is PgpAddKeyViewModel -> {
                    assertTrue(vm.isSavePassToListChecked.value)
                    passwords = listOf(vm.password.value)
                    vm.onCreateSubkeyClick()
                    vm.credentialPrompt.value
                }
                is CreateKeyStoreViewModel -> {
                    assertTrue(vm.isSaveStorePassToListChecked.value && vm.isSaveKeyPassToListChecked.value)
                    passwords = listOf(vm.keystorePassword.value, vm.aliasPassword.value)
                    vm.onCreate()
                    vm.credentialPrompt.value
                }
                is AddKeystoreKeyViewModel -> {
                    assertTrue(vm.isSavePassToListChecked.value)
                    passwords = listOf(vm.keyPassword.value)
                    vm.onAddKeyClick()
                    vm.credentialPrompt.value
                }
                else -> error("Unexpected creation view model")
            }
            assertTrue(passwords.all { it.isNotEmpty() } && passwords.distinct().size == passwords.size)
            assertTrue(prompt is CredentialPrompt.KeepBeforeCreating)
            assertTrue(prompt.credentials.map { it.value } == passwords)
            assertTrue(creations.isEmpty() && entries.isEmpty())
            passwords
        }
        onNodeWithText(if (generated.size == 2) "I have kept them" else "I have kept it").performClick()
        return generated
    }

    private fun withForm(point: Point, checkForm: ComposeUiTest.() -> Unit) {
        val application = koinApplication { modules(viewModels(point)) }
        try {
            runComposeUiTest {
                setContent {
                    KoinIsolatedContext(application) {
                        CompositionLocalProvider(LocalSaveableStateRegistry provides registry) {
                            rememberSaveable { mutableStateOf(ROOT_MARKER) }
                            scope = rememberCoroutineScope()
                            PassMan(onThemeModeChanged = {})
                        }
                    }
                }
                onNodeWithText("Login").performClick()
                waitForText("Username")
                onNodeWithText("Username").performTextInput("mia")
                onNodeWithText("Password").performTextInput("correct-Horse-battery-9")
                onNodeWithText("Login").performClick()
                waitForText("Passwords")
                openDestination(point)
                try {
                    checkForm()
                } finally {
                    release.complete(Unit)
                }
            }
        } finally {
            application.close()
        }
    }

    private fun ComposeUiTest.openDestination(point: Point) {
        val home = runOnIdle { instances.filterIsInstance<HomeViewModel>().single() }
        if (point == Point.Pgp) {
            runOnIdle { home.onPgpClick() }
            waitForText("No PGP keys")
            runOnIdle { home.onActionClick(HomeSection.Pgp) }
        } else {
            runOnIdle { home.onKeystoreClick() }
            waitForText(store.name)
            if (point == Point.Alias) {
                onNodeWithText(store.name).performClick()
                waitForText("Unlock keystore")
                onNodeWithText("Keystore password").performTextInput(STORE_PASSWORD)
                onNodeWithText("Unlock").performClick()
                waitForText("Key Alias")
                onNodeWithContentDescription("Add").performClick()
            } else {
                runOnIdle { home.onActionClick(HomeSection.Keystore) }
            }
        }
        waitForText(point.form)
    }

    private fun ComposeUiTest.waitForText(text: String) {
        waitUntilExactlyOneExists(hasText(text), timeoutMillis = WAIT_TIMEOUT_MILLIS)
        onNodeWithText(text).assertIsDisplayed()
    }

    private suspend fun pauseBeforeSuccess() {
        // Capture the submitting job before NonCancellable replaces it.
        submission = currentCoroutineContext().job
        withContext(NonCancellable) {
            entered.complete(Unit)
            release.await()
        }
        returned.complete(Unit)
    }

    private fun <T : ViewModel> T.record(): T = also { instances.add(it) }

    private fun viewModels(point: Point) = module {
        val getKeystore = mockk<GetKeystore> {
            coEvery { this@mockk.invoke(any()) } returns flowOf(KeystoreLookup.Found(store))
        }
        val addPassword = mockk<AddPassword> {
            coEvery { this@mockk.invoke(capture(entries)) } coAnswers {
                if (point == Point.StoreInsertion && entries.size == 1) pauseBeforeSuccess()
                true
            }
        }
        viewModel { SessionLockViewModel(RecordUserActivity(UserActivityClock()), ObserveSessionLock(persistence)).record() }
        viewModel { SplashViewModel().record() }
        viewModel {
            LoginViewModel(
                loginUser = mockk { coEvery { this@mockk.invoke(any()) } returns Outcome.Success(UserState.LoggedIn) },
                getKnownUsernames = mockk { coEvery { this@mockk.invoke(Unit) } returns emptyList() },
                loginAttemptThrottle = LoginAttemptThrottle(),
                getBiometricUnlockState = mockk {
                    coEvery { this@mockk.invoke(any()) } returns BiometricUnlockState.Unsupported
                },
                offerBiometricUnlock = mockk { coEvery { this@mockk.invoke(Unit) } returns false },
                setBiometricUnlock = mockk(),
            ).record()
        }
        viewModel {
            HomeViewModel(importPgpKeys = mockk(), importKeystore = mockk(), logoutUser = mockk()).record()
        }
        viewModel {
            PasswordHomeViewModel(
                getPasswordEntries = mockk { every { observe(any()) } returns flowOf(emptyList()) },
                syncPasswords = mockk(),
                getSyncTargets = mockk(),
                updateTrustedDeviceHost = mockk(),
                deletePasswords = mockk(),
            ).record()
        }
        viewModel {
            PgpHomeViewModel(
                getAllKeys = mockk { coEvery { this@mockk.invoke(Unit) } returns flowOf(emptyList()) },
                syncPgpKeys = mockk(),
                getSyncTargets = mockk(),
                updateTrustedDeviceHost = mockk(),
                deletePgpKey = mockk(),
                importDeveloperKey = mockk(),
            ).record()
        }
        viewModel {
            KeystoreHomeViewModel(
                getAllKeystores = mockk { coEvery { this@mockk.invoke(Unit) } returns flowOf(listOf(store)) },
                syncKeystores = mockk(),
                getSyncTargets = mockk(),
                updateTrustedDeviceHost = mockk(),
                deleteKeystore = mockk(),
                getAppUser = mockk { coEvery { this@mockk.invoke(Unit) } returns flowOf(AppUser.Anonymous) },
            ).record()
        }
        viewModel { params ->
            KeystoreDetailsViewModel(
                keystorePath = params[0],
                keystoreName = params[1],
                getKeystore = getKeystore,
                getKeystoreAliases = mockk { coEvery { this@mockk.invoke(any()) } returns Outcome.Success(emptyList()) },
                endLostSession = mockk(),
                deleteKeystore = mockk(),
                deleteKeystoreKey = mockk(),
                shareFile = mockk(),
            ).record()
        }
        viewModel {
            PgpAddKeyViewModel(
                createPgpKey = mockk {
                    coEvery { this@mockk.invoke(any()) } coAnswers {
                        creations.add(listOf(firstArg<CreatePgpKeyPair.CreatePgpKey>().password))
                        pauseBeforeSuccess()
                        Outcome.Success("created")
                    }
                },
                addPassword = addPassword,
                copyToClipboard = mockk(),
            ).record()
        }
        viewModel {
            CreateKeyStoreViewModel(
                createKeyStore = mockk {
                    coEvery { this@mockk.invoke(any()) } coAnswers {
                        val request = firstArg<CreateStore.CreateRequest>()
                        creations.add(listOf(request.keystorePassword, request.aliasPassword))
                        if (point == Point.Store) pauseBeforeSuccess()
                        Outcome.Success(store)
                    }
                },
                addPassword = addPassword,
                copyToClipboard = mockk(),
            ).record()
        }
        viewModel { params ->
            AddKeystoreKeyViewModel(
                keystorePath = params[0],
                keystoreName = params[1],
                getKeystore = getKeystore,
                addKeystoreKey = mockk {
                    coEvery { this@mockk.invoke(any()) } coAnswers {
                        creations.add(listOf(firstArg<AddKeystoreKey.UpdateKeystoreRequest>().newKeyPassword))
                        pauseBeforeSuccess()
                        Outcome.Success(Unit)
                    }
                },
                addPassword = addPassword,
                copyToClipboard = mockk(),
            ).record()
        }
    }
}
