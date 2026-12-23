package ai.passman.screens.ui

import ai.passman.domain.base.DefaultContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.keystore.GetKeystoreAliases
import ai.passman.domain.keystore.exception.KeystoreFailure
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.user.LoginAttemptThrottle
import ai.passman.domain.user.LogoutUser
import ai.passman.domain.user.lock.EndLostSession
import ai.passman.domain.user.lock.InMemorySessionLockPersistence
import ai.passman.domain.user.lock.ObserveSessionLock
import ai.passman.domain.user.lock.RecordUserActivity
import ai.passman.domain.user.lock.UserActivityClock
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.BiometricUnlockState
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.persistences.InMemoryUserEventsPersistence
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.viewmodel.home.HomeViewModel
import ai.passman.viewmodel.keystore.KeystoreHomeViewModel
import ai.passman.viewmodel.keystore.details.KeystoreDetailsViewModel
import ai.passman.viewmodel.lock.SessionLockViewModel
import ai.passman.viewmodel.login.LoginViewModel
import ai.passman.viewmodel.passphrase.PasswordHomeViewModel
import ai.passman.viewmodel.splash.SplashViewModel
import androidx.compose.foundation.ExperimentalFoundationApi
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
import androidx.lifecycle.viewModelScope
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import org.koin.compose.KoinIsolatedContext
import org.koin.core.module.dsl.viewModel
import org.koin.dsl.koinApplication
import org.koin.dsl.module

@OptIn(ExperimentalTestApi::class, ExperimentalFoundationApi::class, InternalCoroutinesApi::class)
class PassManKeystoreSessionTest {
    private val store = KeyStoreInfo("/stores", "release.pfx", "", emptyList(), KeyStoreType.PKCS12)
    private val password = "existing-store-password"
    private val user = AppUser.LoggedIn("mia", Password("hash", "salt"))
    private val locks = InMemorySessionLockPersistence()
    private val aliases = mockk<GetKeystoreAliases>()
    private val loadError = CompletableDeferred<Unit>()
    private lateinit var home: HomeViewModel
    private lateinit var details: KeystoreDetailsViewModel
    private val application = koinApplication { modules(viewModels()) }

    @AfterTest
    fun tearDown() {
        application.close()
    }

    @Test
    fun lostSessionReturnsToLoginAndBackCannotReopenDetails() = runComposeUiTest {
        unlock(Outcome.Error("Sign in again to use this keystore.", KeystoreFailure.NoSession))

        waitForText("Username")
        assertLocked()
        onNodeWithContentDescription("back").performSemanticsAction(SemanticsActions.OnClick)
        assertLocked()
    }

    @Test
    fun successfulUnlockStaysOnDetails() = runComposeUiTest {
        val key = KeystoreKey("signing", "", KeystoreKeyAlgorithm.RSA)
        unlock(Outcome.Success(listOf(key)))

        waitForText(key.keyAlias)
        onNodeWithText("Key Alias").assertIsDisplayed()
        onNodeWithText("Username").assertDoesNotExist()
        onNodeWithText("Error Loading keystore").assertDoesNotExist()
        assertFalse(loadError.isCompleted)
        runOnIdle { assertTrue(details.viewModelScope.coroutineContext.job.isActive) }
    }

    private fun ComposeUiTest.unlock(result: Outcome<List<KeystoreKey>>) {
        val request = GetKeystoreAliases.AliasListRequest(store.path, store.name, password)
        coEvery { aliases.invoke(request) } returns result
        setContent {
            KoinIsolatedContext(application) {
                PassMan(onThemeModeChanged = {})
            }
        }
        onNodeWithText("Login").performClick()
        waitForText("Username")
        onNodeWithText("Username").performTextInput(user.userName)
        onNodeWithText("Password").performTextInput("correct-Horse-battery-9")
        onNodeWithText("Login").performClick()
        waitForText("Passwords")
        runOnIdle { home.onKeystoreClick() }
        waitForText(store.name)
        onNodeWithText(store.name).performClick()
        waitForText("Unlock keystore")
        onNodeWithText("Keystore password").performTextInput(password)
        onNodeWithContentDescription("Toggle keystore password visibility").performClick()
        runOnIdle {
            assertTrue(details.keyStorePassword.value == password)
            // A transient error would disappear from semantics when the root removes Details.
            details.viewModelScope.launch(Dispatchers.Unconfined) {
                details.isError.collect { if (it) loadError.complete(Unit) }
            }
        }
        assertTrue(passwordInSemantics())
        onNodeWithText("Unlock").performClick()
    }

    private fun ComposeUiTest.assertLocked() {
        mainClock.advanceTimeByFrame()
        waitForIdle()
        onNodeWithText("Username").assertIsDisplayed()
        onNodeWithText("Login").assertIsDisplayed()
        onNodeWithText("Key Alias").assertDoesNotExist()
        onNodeWithText(store.name).assertDoesNotExist()
        onNodeWithText("Error Loading keystore").assertDoesNotExist()
        assertFalse(loadError.isCompleted)
        assertFalse(passwordInSemantics())
        runOnIdle {
            assertTrue(details.keyStorePassword.value.isEmpty())
            assertTrue(details.viewModelScope.coroutineContext.job.isCancelled)
        }
    }

    private fun ComposeUiTest.passwordInSemantics(): Boolean {
        val matcher = SemanticsMatcher("contains the keystore password") { node ->
            node.config.getOrNull(SemanticsProperties.Text)?.any { password in it.text } == true ||
                node.config.getOrNull(SemanticsProperties.EditableText)?.text?.contains(password) == true ||
                node.config.getOrNull(SemanticsProperties.InputText)?.text?.contains(password) == true
        }
        return onAllNodes(matcher, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() ||
            onAllNodes(matcher).fetchSemanticsNodes().isNotEmpty()
    }

    private fun ComposeUiTest.waitForText(text: String) {
        waitUntilExactlyOneExists(hasText(text), timeoutMillis = 60_000)
        onNodeWithText(text).assertIsDisplayed()
    }

    private fun viewModels() = module {
        val preferences = mockk<UserPreferences>(relaxed = true) {
            coEvery { getUser() } returns user
        }
        val events = InMemoryUserEventsPersistence(DefaultContextFacade())
        val logout = LogoutUser(preferences, mockk(relaxed = true), mockk(relaxed = true), events)
        val endLostSession = EndLostSession(events, preferences, logout, locks)
        viewModel { SessionLockViewModel(RecordUserActivity(UserActivityClock()), ObserveSessionLock(locks)) }
        viewModel { SplashViewModel() }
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
            )
        }
        viewModel {
            HomeViewModel(importPgpKeys = mockk(), importKeystore = mockk(), logoutUser = logout).also { home = it }
        }
        viewModel {
            PasswordHomeViewModel(
                getPasswordEntries = mockk { coEvery { this@mockk.invoke(Unit) } returns flowOf(emptyList()) },
                syncPasswords = mockk(),
                getSyncTargets = mockk(),
                updateTrustedDeviceHost = mockk(),
                deletePasswords = mockk(),
            )
        }
        viewModel {
            KeystoreHomeViewModel(
                getAllKeystores = mockk { coEvery { this@mockk.invoke(Unit) } returns flowOf(listOf(store)) },
                syncKeystores = mockk(),
                getSyncTargets = mockk(),
                updateTrustedDeviceHost = mockk(),
                deleteKeystore = mockk(),
                getAppUser = mockk { coEvery { this@mockk.invoke(Unit) } returns flowOf(user) },
            )
        }
        viewModel { params ->
            KeystoreDetailsViewModel(
                keystorePath = params[0],
                keystoreName = params[1],
                getKeystore = mockk { coEvery { this@mockk.invoke(any()) } returns flowOf(KeystoreLookup.Found(store)) },
                getKeystoreAliases = aliases,
                endLostSession = endLostSession,
                deleteKeystore = mockk(),
                deleteKeystoreKey = mockk(),
                shareFile = mockk(),
            ).also { details = it }
        }
    }
}
