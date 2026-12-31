package ai.passman.screens.ui

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.user.LoginAttemptThrottle
import ai.passman.domain.user.ValidateSignUpCredentials
import ai.passman.domain.user.lock.InMemorySessionLockPersistence
import ai.passman.domain.user.lock.ObserveSessionLock
import ai.passman.domain.user.lock.RecordUserActivity
import ai.passman.domain.user.lock.UserActivityClock
import ai.passman.domain.user.models.BiometricAvailability
import ai.passman.domain.user.models.BiometricUnlockState
import ai.passman.viewmodel.home.HomeViewModel
import ai.passman.viewmodel.lock.SessionLockViewModel
import ai.passman.viewmodel.login.LoginViewModel
import ai.passman.viewmodel.passphrase.PasswordHomeViewModel
import ai.passman.viewmodel.signup.SignUpViewModel
import ai.passman.viewmodel.splash.SplashViewModel
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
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
import io.mockk.every
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import org.koin.compose.KoinIsolatedContext
import org.koin.core.module.dsl.viewModel
import org.koin.dsl.koinApplication
import org.koin.dsl.module

private const val WAIT_TIMEOUT_MILLIS = 10_000L
private const val PASSWORD = "correct-Horse-battery-9"

@OptIn(ExperimentalTestApi::class, ExperimentalFoundationApi::class, InternalCoroutinesApi::class)
class PassManIdleLockTest {
    private val persistence = InMemorySessionLockPersistence()
    private val homeJobs = mutableListOf<Job>()
    private val passwordHomeJobs = mutableListOf<Job>()
    private lateinit var scope: CoroutineScope
    private val entry = PasswordEntry(
        id = "1",
        entryName = "Private mailbox",
        username = "mia",
        password = "mail-password",
        website = "",
        notes = "",
        dateCreated = 0L,
        uuid = "mailbox",
    )
    private val application = koinApplication { modules(viewModels()) }

    @AfterTest
    fun tearDown() {
        application.close()
    }

    @Test
    fun `Back after login and idle lock cannot return to Home or its password entry`() = runComposeUiTest {
        openForm("Login")
        submitForm()
        lock()
        checkBack()
    }

    @Test
    fun `idle lock after login clears both Home view models`() = runComposeUiTest {
        openForm("Login")
        submitForm()
        lock()
        assertHomesCleared(sessions = 1)
    }

    @Test
    fun `idle lock after sign-up clears both Home view models and Back stays on Login`() = runComposeUiTest {
        openForm("Sign Up")
        submitForm(signUp = true)
        lock()
        assertHomesCleared(sessions = 1)
        checkBack()
    }

    @Test
    fun `after two logins and idle locks Back stays on Login and both sessions are cleared`() = runComposeUiTest {
        openForm("Login")
        repeat(2) {
            submitForm()
            lock()
        }
        checkBack()
        assertHomesCleared(sessions = 2)
    }

    private fun ComposeUiTest.openForm(button: String) {
        setContent {
            KoinIsolatedContext(application) {
                scope = rememberCoroutineScope()
                PassMan(onThemeModeChanged = {})
            }
        }
        onNodeWithText(button).performClick()
        waitForText("Username")
    }

    private fun ComposeUiTest.submitForm(signUp: Boolean = false) {
        onNodeWithText("Username").performTextInput("mia")
        onNodeWithText("Password").performTextInput(PASSWORD)
        if (signUp) onNodeWithText("Confirm password").performTextInput(PASSWORD)
        onNodeWithText(if (signUp) "Sign Up" else "Login").performClick()
        waitForText(entry.entryName)
        onNodeWithText("Passwords").assertIsDisplayed()
        runOnIdle {
            assertTrue(homeJobs.last().isActive)
            assertTrue(passwordHomeJobs.last().isActive)
        }
    }

    private fun ComposeUiTest.lock() {
        runOnIdle { scope.launch { persistence.update() } }
        waitForText("Username")
        assertLocked()
    }

    private fun ComposeUiTest.checkBack() {
        // Back changes the destination lifecycle synchronously, so its click must run on the UI thread.
        onNodeWithContentDescription("back").performSemanticsAction(SemanticsActions.OnClick)
        assertLocked()
    }

    private fun ComposeUiTest.assertLocked() {
        // Let the host process Back before checking that the screen stayed the same.
        mainClock.advanceTimeByFrame()
        waitForIdle()
        onNodeWithText("Passwords").assertDoesNotExist()
        onNodeWithText(entry.entryName).assertDoesNotExist()
        onNodeWithText("Username").assertIsDisplayed()
        onNodeWithText("Login").assertIsDisplayed()
    }

    private fun ComposeUiTest.assertHomesCleared(sessions: Int) = runOnIdle {
        assertEquals(sessions, homeJobs.size)
        assertEquals(sessions, passwordHomeJobs.size)
        homeJobs.forEachIndexed { index, job ->
            assertTrue(job.isCancelled, "HomeViewModel for session ${index + 1} was not cleared")
            assertTrue(
                passwordHomeJobs[index].isCancelled,
                "PasswordHomeViewModel for session ${index + 1} was not cleared",
            )
        }
    }

    private fun ComposeUiTest.waitForText(text: String) {
        waitUntilExactlyOneExists(hasText(text), timeoutMillis = WAIT_TIMEOUT_MILLIS)
        onNodeWithText(text).assertIsDisplayed()
    }

    private fun viewModels() = module {
        viewModel { SessionLockViewModel(RecordUserActivity(UserActivityClock()), ObserveSessionLock(persistence)) }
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
            SignUpViewModel(
                signUpUser = mockk { coEvery { this@mockk.invoke(any()) } returns Outcome.Success(UserState.LoggedIn) },
                validateSignUpCredentials = ValidateSignUpCredentials(),
                getBiometricAvailability = mockk {
                    coEvery { this@mockk.invoke(Unit) } returns BiometricAvailability.NoHardware
                },
                setBiometricUnlock = mockk(),
                recordBiometricUnlockOffered = mockk(),
            )
        }
        viewModel {
            HomeViewModel(importPgpKeys = mockk(), importKeystore = mockk(), logoutUser = mockk())
                .also { homeJobs += it.viewModelScope.coroutineContext.job }
        }
        viewModel {
            PasswordHomeViewModel(
                getPasswordEntries = mockk { every { observe(any()) } returns flowOf(listOf(entry)) },
                syncPasswords = mockk(),
                getSyncTargets = mockk(),
                updateTrustedDeviceHost = mockk(),
                deletePasswords = mockk(),
            ).also { passwordHomeJobs += it.viewModelScope.coroutineContext.job }
        }
    }
}
