package ai.passman.viewmodel.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.exception.Failure
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.settings.GetClipboardExpiry
import ai.passman.domain.settings.GetPortableVaultAccess
import ai.passman.domain.settings.GetThemeMode
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.settings.ListOlderVaultCopies
import ai.passman.domain.settings.ObserveVaultMessages
import ai.passman.domain.settings.RemoveOlderVaultCopies
import ai.passman.domain.settings.SetClipboardExpiry
import ai.passman.domain.settings.SetThemeMode
import ai.passman.domain.settings.UpgradePortableVaultRecovery
import ai.passman.domain.settings.model.ClipboardExpiry
import ai.passman.domain.settings.model.OlderVaultCopies
import ai.passman.domain.settings.model.OlderVaultCopy
import ai.passman.domain.settings.model.OlderVaultCopyStatus
import ai.passman.domain.settings.model.OlderVaultFormat
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.PortableVaultRecoveryFormat
import ai.passman.domain.settings.model.PortableVaultStatus
import ai.passman.domain.settings.model.PortableVaultUpgradeProposal
import ai.passman.domain.settings.model.ThemeMode
import ai.passman.domain.settings.repository.ClipboardPreferences
import ai.passman.domain.settings.repository.OlderVaultCopiesRepository
import ai.passman.domain.settings.repository.PortableVaultRepository
import ai.passman.domain.settings.repository.ThemePreferences
import ai.passman.domain.user.ChangeUserPassword
import ai.passman.domain.user.GetBiometricUnlockState
import ai.passman.domain.initialization.GetAppVersion
import ai.passman.domain.initialization.models.AppInformation
import ai.passman.domain.initialization.models.Environment
import ai.passman.domain.initialization.models.Version
import ai.passman.domain.user.SetBiometricUnlock
import ai.passman.domain.user.VerifyMasterPassword
import ai.passman.domain.user.ValidateSignUpCredentials
import ai.passman.domain.user.exception.AuthFailure
import ai.passman.domain.user.lock.InMemorySessionLockPersistence
import ai.passman.domain.user.lock.ObserveSessionLock
import ai.passman.domain.user.lock.RecordUserActivity
import ai.passman.domain.user.lock.UserActivityClock
import ai.passman.domain.user.models.BiometricAvailability
import ai.passman.domain.user.models.BiometricUnlockState
import ai.passman.domain.user.repository.BiometricUnlockRepository
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.domain.user.repository.UserRepository
import ai.passman.viewmodel.lock.SessionLockViewModel
import androidx.lifecycle.ViewModelStore
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk

/**
 * The clipboard-expiry toggle is a security setting the user can reach the instant the screen
 * appears, while the stored value it renders is still being read. What must never happen is the
 * switch answering to anything other than the last thing the user said.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SettingsViewModelTest {

    private val preferences = FakeClipboardPreferences(ClipboardExpiry(enabled = true, duration = 30.seconds))
    private val themePreferences = FakeThemePreferences(ThemeMode.System)
    private val biometricUnlock = FakeBiometricUnlockRepository()
    private val sessionLock = InMemorySessionLockPersistence()
    private val vault = GatedPortableVaultRepository()
    private val vaultMessages = ObserveVaultMessages()
    private val verifier = GatedVerifier()

    @BeforeTest
    fun setup() {
        // Standard, not unconfined: the point of these tests is what happens while the startup
        // read is still outstanding, so nothing may run until the test says so.
        Dispatchers.setMain(StandardTestDispatcher())
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun newVm(
        userRepository: UserRepository = UnusedUserRepository,
        getPortableVaultAccess: GetPortableVaultAccess? = null,
        copyToClipboard: CopyToClipboard? = null,
        upgradePortableVaultRecovery: UpgradePortableVaultRecovery? = null,
        biometrics: FakeBiometricUnlockRepository = biometricUnlock,
        listOlderVaultCopies: ListOlderVaultCopies? = null,
        removeOlderVaultCopies: RemoveOlderVaultCopies? = null,
    ) = SettingsViewModel(
        changeUserPassword = ChangeUserPassword(userRepository, RecordingUserPreferences, ValidateSignUpCredentials()),
        getClipboardExpiry = GetClipboardExpiry(preferences),
        setClipboardExpiry = SetClipboardExpiry(preferences),
        getThemeMode = GetThemeMode(themePreferences),
        setThemeMode = SetThemeMode(themePreferences),
        getBiometricUnlockState = GetBiometricUnlockState(biometrics, RecordingUserPreferences),
        setBiometricUnlock = SetBiometricUnlock(biometrics, RecordingUserPreferences),
        getAppVersion = GetAppVersion(TEST_APP_INFORMATION),
        verifyMasterPassword = VerifyMasterPassword(userRepository, RecordingUserPreferences),
        observeSessionLock = ObserveSessionLock(sessionLock),
        getPortableVaultAccess = getPortableVaultAccess,
        copyToClipboard = copyToClipboard,
        upgradePortableVaultRecovery = upgradePortableVaultRecovery,
        listOlderVaultCopies = listOlderVaultCopies,
        removeOlderVaultCopies = removeOlderVaultCopies,
    )

    @Test
    fun `the stored setting is what the toggle ends up showing`() = runTest {
        preferences.stored = ClipboardExpiry(enabled = false, duration = 90.seconds)
        val vm = newVm()

        runCurrent()

        assertFalse(vm.clipboardExpiryEnabled.value)
        assertEquals(90, vm.clipboardExpirySeconds.value)
    }

    /** Until it arrives the switch shows the default, which is what a fresh install has anyway. */
    @Test
    fun `the toggle shows the expiry as on until the stored value arrives`() {
        val vm = newVm()

        assertTrue(vm.clipboardExpiryEnabled.value)
        assertEquals(30, vm.clipboardExpirySeconds.value)
    }

    /**
     * The race the guard exists for. The user reaches the switch before the startup read lands, and
     * the value that was stored *before* they touched it arrives afterwards. Without the guard it
     * overwrites their choice: the switch flips back under their finger, the write they triggered
     * has already gone to the store, and the screen now disagrees with the setting.
     */
    @Test
    fun `a stored value arriving after the user has toggled does not undo their choice`() = runTest {
        preferences.gateFirstRead()
        val vm = newVm()
        runCurrent()

        vm.onClipboardExpiryToggled(false)
        runCurrent()

        // Only now does the startup read — begun before the tap — complete, carrying the old value.
        preferences.releaseFirstRead()
        runCurrent()

        assertFalse(
            vm.clipboardExpiryEnabled.value,
            "the startup read flipped the switch back on over the user's choice",
        )
        assertEquals(
            ClipboardExpiry(enabled = false, duration = 30.seconds),
            preferences.stored,
            "the user's choice must still be what was persisted",
        )
    }

    @Test
    fun `toggling persists the flag and keeps the configured duration`() = runTest {
        preferences.stored = ClipboardExpiry(enabled = true, duration = 90.seconds)
        val vm = newVm()
        runCurrent()

        vm.onClipboardExpiryToggled(false)
        runCurrent()

        assertEquals(ClipboardExpiry(enabled = false, duration = 90.seconds), preferences.stored)
        assertFalse(vm.clipboardExpiryEnabled.value)
        assertEquals(90, vm.clipboardExpirySeconds.value)
    }

    @Test
    fun `dismissing a failed change clears all passwords and the error before reopening`() = runTest {
        val repository = GatedUserRepository()
        val vm = newVm(repository)
        vm.onChangePasswordDialogOpened()
        vm.typeAcceptablePasswords()
        vm.onChangePasswordClicked()
        repository.finish(Outcome.Error("Password is incorrect", TestFailure))
        runCurrent()
        assertEquals("Password is incorrect", vm.changePasswordError.value)
        vm.assertPasswordFields(MASTER_PASSWORD, NEW_PASSWORD)

        vm.onChangePasswordDialogDismissed()
        assertFalse(vm.changePasswordDialogVisible.value)
        vm.assertPasswordFields("", "")
        assertNull(vm.changePasswordError.value)

        vm.onChangePasswordDialogOpened()
        assertTrue(vm.changePasswordDialogVisible.value)
        vm.assertPasswordFields("", "")
        assertNull(vm.changePasswordError.value)
    }

    @Test
    fun `reopening the dialog clears late password updates after dismissal`() = runTest {
        val vm = newVm()
        vm.onChangePasswordDialogOpened()
        vm.onChangePasswordDialogDismissed()
        vm.typeAcceptablePasswords()

        vm.onChangePasswordDialogOpened()

        assertTrue(vm.changePasswordDialogVisible.value)
        vm.assertPasswordFields("", "")
    }

    @Test
    fun `edits after submit do not change the passwords sent to the repository`() = runTest {
        val repository = mockk<UserRepository>()
        coEvery { repository.changeUserPassword(any(), any()) } returns
            Outcome.Success(AppUser.LoggedIn("alice", Password("h", "s", null)))
        val vm = newVm(repository)
        vm.onChangePasswordDialogOpened()
        vm.typeAcceptablePasswords()

        vm.onChangePasswordClicked()
        vm.onNewPasswordChanged("different-new-password")
        vm.onOldPasswordChanged("different-old-password")
        runCurrent()

        coVerify(exactly = 1) { repository.changeUserPassword(MASTER_PASSWORD, NEW_PASSWORD) }
    }

    @Test
    fun `a mismatched confirmation blocks the change until corrected`() = runTest {
        val repository = GatedUserRepository()
        val vm = newVm(repository)
        vm.onChangePasswordDialogOpened()
        vm.typeAcceptablePasswords()
        val mismatch = "$NEW_PASSWORD "
        vm.onConfirmNewPasswordChanged(mismatch)

        vm.onChangePasswordClicked()
        assertFalse(vm.isChangingPassword.value)
        runCurrent()
        assertEquals(0, repository.calls)
        assertFalse(vm.isChangingPassword.value)
        assertTrue(vm.changePasswordDialogVisible.value)
        assertEquals("Passwords do not match", vm.changePasswordError.value)
        vm.assertPasswordFields(MASTER_PASSWORD, NEW_PASSWORD, mismatch)

        vm.onConfirmNewPasswordChanged(NEW_PASSWORD)
        assertNull(vm.changePasswordError.value)
        vm.onChangePasswordClicked()
        runCurrent()
        assertEquals(1, repository.calls)
        repository.finish(Outcome.Success(AppUser.LoggedIn("alice", Password("h", "s", null))))
        runCurrent()
        assertFalse(vm.isChangingPassword.value)
        assertFalse(vm.changePasswordDialogVisible.value)
        assertNull(vm.changePasswordError.value)
    }

    @Test
    fun `a successful change clears all three password fields`() = runTest {
        val repository = GatedUserRepository()
        val vm = newVm(repository)
        vm.onChangePasswordDialogOpened()
        vm.typeAcceptablePasswords()
        vm.assertPasswordFields(MASTER_PASSWORD, NEW_PASSWORD)

        vm.onChangePasswordClicked()
        repository.finish(Outcome.Success(AppUser.LoggedIn("alice", Password("h", "s", null))))
        runCurrent()

        assertEquals(1, repository.calls)
        assertFalse(vm.changePasswordDialogVisible.value)
        vm.assertPasswordFields("", "")
    }

    /**
     * A master-password change is seconds of Argon2id, and this ViewModel dies with the back stack.
     * A user who dismissed the dialog and logged out mid-change had the job cancelled under them and
     * was told nothing, so the dialog has to hold them there until the outcome is known: no dismiss,
     * no second submit, and a progress indicator while it runs.
     */
    @Test
    fun `the dialog reports the change as in flight until the outcome arrives`() = runTest {
        val repository = GatedUserRepository()
        val vm = newVm(repository)
        vm.onChangePasswordDialogOpened()
        vm.typeAcceptablePasswords()
        runCurrent()

        vm.onChangePasswordClicked()
        runCurrent()

        assertTrue(vm.isChangingPassword.value, "the change is running; the dialog must say so")
        vm.onChangePasswordDialogDismissed()
        assertTrue(vm.changePasswordDialogVisible.value, "a dismiss mid-change must be ignored")
        assertTrue(vm.isChangingPassword.value)
        vm.assertPasswordFields(MASTER_PASSWORD, NEW_PASSWORD)

        repository.finish(Outcome.Success(AppUser.LoggedIn("alice", Password("h", "s", null))))
        runCurrent()

        assertFalse(vm.isChangingPassword.value)
        assertFalse(vm.changePasswordDialogVisible.value, "a successful change closes the dialog")
        assertEquals("Master password changed", vm.userMessages.receive())
    }

    /** A second tap while the first change is still running would race its own credential write. */
    @Test
    fun `a second submit while a change is running is ignored`() = runTest {
        val repository = GatedUserRepository()
        val vm = newVm(repository)
        vm.typeAcceptablePasswords()
        vm.onChangePasswordClicked()
        runCurrent()

        vm.onChangePasswordClicked()
        runCurrent()

        assertEquals(1, repository.calls, "the change must not be launched twice")
        repository.finish(Outcome.Success(AppUser.LoggedIn("alice", Password("h", "s", null))))
        runCurrent()
    }

    /** A failure keeps the user in front of the dialog, with the message the change produced. */
    @Test
    fun `a failed change leaves the dialog open with its message`() = runTest {
        val repository = GatedUserRepository()
        val vm = newVm(repository)
        vm.onChangePasswordDialogOpened()
        vm.typeAcceptablePasswords()
        vm.onChangePasswordClicked()
        runCurrent()

        repository.finish(Outcome.Error("Password is incorrect", TestFailure))
        runCurrent()

        assertFalse(vm.isChangingPassword.value)
        assertTrue(vm.changePasswordDialogVisible.value, "a failed change must not close the dialog")
        vm.assertPasswordFields(MASTER_PASSWORD, NEW_PASSWORD)
        assertEquals("Password is incorrect", vm.userMessages.receive())
        assertEquals(
            "Password is incorrect",
            vm.changePasswordError.value,
            "the dialog is in front of the snackbar, so the reason has to be readable inside it",
        )

        // Editing a field makes the message stale — it described what was typed before.
        vm.onOldPasswordChanged("another guess")
        assertNull(vm.changePasswordError.value)

        // And with nothing in flight, the user can now leave.
        vm.onChangePasswordDialogDismissed()
        assertFalse(vm.changePasswordDialogVisible.value)
    }

    /**
     * The use case refuses a new password the login path could never match — blank, too short — before
     * the repository sees it, and what it says is what the dialog has to show. [UnusedUserRepository]
     * throws if the change reaches it, so this also proves the refusal happens first.
     */
    @Test
    fun `a refused new password keeps the dialog open with an actionable reason`() = runTest {
        val vm = newVm()
        vm.onChangePasswordDialogOpened()
        vm.onOldPasswordChanged("old-master-password")
        vm.onNewPasswordChanged("   ")
        vm.onConfirmNewPasswordChanged("   ")
        vm.onChangePasswordClicked()
        runCurrent()

        val reason = "Master password must be at least ${ValidateSignUpCredentials.MIN_PASSWORD_LENGTH} characters"
        assertFalse(vm.isChangingPassword.value)
        assertTrue(vm.changePasswordDialogVisible.value, "a refused change must not close the dialog")
        assertEquals(reason, vm.changePasswordError.value)
        assertEquals(reason, vm.userMessages.receive())
    }

    @Test
    fun `each theme selection updates state and persists`() = runTest {
        val vm = newVm()
        runCurrent()

        listOf(ThemeMode.System, ThemeMode.Light, ThemeMode.Dark).forEach { mode ->
            vm.onThemeModeSelected(mode)
            runCurrent()

            assertEquals(mode, vm.themeMode.value)
            assertEquals(mode, themePreferences.stored)
        }
    }

    @Test
    fun `a stored theme arriving after the user selects a mode does not undo their choice`() = runTest {
        themePreferences.stored = ThemeMode.Light
        themePreferences.gateFirstRead()
        val vm = newVm()
        runCurrent()

        vm.onThemeModeSelected(ThemeMode.Dark)
        runCurrent()

        themePreferences.releaseFirstRead()
        runCurrent()

        assertEquals(
            ThemeMode.Dark,
            vm.themeMode.value,
            "the startup read overwrote the user's selected theme",
        )
        assertEquals(ThemeMode.Dark, themePreferences.stored)
    }

    private val olderCopy = OlderVaultCopy("vault.premigration.v2", OlderVaultFormat.SuiteFive, OlderVaultCopyStatus.Ready)
    private val review = object : OlderVaultCopies("personal", listOf(olderCopy)) {}

    @Test
    fun `older copies need the master password and a separate single confirmation`() = runTest {
        val list = mockk<ListOlderVaultCopies>()
        val remove = mockk<RemoveOlderVaultCopies>()
        val results = listOf(olderCopy.copy(status = OlderVaultCopyStatus.Changed))
        coEvery { list.invoke() } returns Outcome.Success(review)
        coEvery { remove.invoke(review, emptySet()) } returns Outcome.Success(results)
        val vm = newVm(AcceptingUserRepository, listOlderVaultCopies = list, removeOlderVaultCopies = remove)
        vm.onOlderVaultCopiesClicked()
        vm.onRecoveryPasswordEntered("wrong")
        runCurrent()
        coVerify(exactly = 0) { list.invoke() }
        assertNull(vm.olderVaultCopies.value)
        assertEquals("That is not your master password.", vm.recoveryPasswordError.value)

        vm.onRecoveryPasswordEntered(MASTER_PASSWORD)
        runCurrent()
        assertEquals(review.files, vm.olderVaultCopies.value)
        assertNull(vm.portableVaultAccess.value)
        coVerify(exactly = 0) { remove.invoke(any(), any()) }
        vm.onOlderVaultCopiesConfirmed()
        vm.onOlderVaultCopiesConfirmed()
        runCurrent()
        assertEquals(results, vm.olderVaultCopies.value)
        vm.onOlderVaultCopiesConfirmed()
        runCurrent()
        coVerify(exactly = 1) { remove.invoke(review, emptySet()) }
    }

    @Test
    fun `leaving Settings or locking interrupts removal and reports it beyond the screen`() = runTest {
        for (lock in listOf(false, true)) {
            val notices = ObserveVaultMessages()
            var stopped = false
            val repository = object : OlderVaultCopiesRepository {
                override suspend fun list(): Outcome<OlderVaultCopies> = Outcome.Success(review)
                override suspend fun remove(review: OlderVaultCopies, chosen: Set<String>): Outcome<List<OlderVaultCopy>> {
                    try {
                        awaitCancellation()
                    } finally {
                        stopped = true
                    }
                }
            }
            val vm = newVm(
                AcceptingUserRepository,
                listOlderVaultCopies = ListOlderVaultCopies(repository),
                removeOlderVaultCopies = RemoveOlderVaultCopies(repository, notices),
            )
            vm.onOlderVaultCopiesClicked()
            vm.onRecoveryPasswordEntered(MASTER_PASSWORD)
            runCurrent()
            vm.onOlderVaultCopiesConfirmed()
            runCurrent()
            assertTrue(vm.removingOlderVaultCopies.value)
            if (lock) sessionLock.update() else vm.onSettingsLeft()
            runCurrent()
            assertTrue(stopped)
            assertNull(vm.olderVaultCopies.value)
            val root = SessionLockViewModel(RecordUserActivity(UserActivityClock()), ObserveSessionLock(sessionLock), notices)
            assertEquals("Removing copies for personal was interrupted. Check the list again.", root.vaultMessages.first())
        }
    }

    @Test
    fun `a refused removal explains why and requires another review`() = runTest {
        val list = mockk<ListOlderVaultCopies>()
        val remove = mockk<RemoveOlderVaultCopies>()
        coEvery { list.invoke() } returns Outcome.Success(review)
        coEvery { remove.invoke(review, emptySet()) } returns Outcome.Error("Could not lock the vault.", TestFailure)
        val vm = newVm(AcceptingUserRepository, listOlderVaultCopies = list, removeOlderVaultCopies = remove)
        vm.onOlderVaultCopiesClicked()
        vm.onRecoveryPasswordEntered(MASTER_PASSWORD)
        runCurrent()
        vm.onOlderVaultCopiesConfirmed()
        runCurrent()
        assertEquals("Could not lock the vault.", vm.olderVaultCopiesError.value)
        assertEquals(OlderVaultCopyStatus.Kept, vm.olderVaultCopies.value?.single()?.status)
        vm.onOlderVaultCopiesConfirmed()
        runCurrent()
        coVerify(exactly = 1) { remove.invoke(review, emptySet()) }
    }

    @Test
    fun `dismissal and session lock both discard permission to remove copies`() = runTest {
        val list = mockk<ListOlderVaultCopies>()
        val remove = mockk<RemoveOlderVaultCopies>()
        coEvery { list.invoke() } returns Outcome.Success(review)
        val vm = newVm(AcceptingUserRepository, listOlderVaultCopies = list, removeOlderVaultCopies = remove)
        for (lock in listOf(false, true)) {
            vm.onOlderVaultCopiesClicked()
            vm.onRecoveryPasswordEntered(MASTER_PASSWORD)
            runCurrent()
            assertEquals(review.files, vm.olderVaultCopies.value)
            if (lock) sessionLock.update() else vm.onPortableVaultDialogDismissed()
            runCurrent()
            assertNull(vm.olderVaultCopies.value)
            vm.onOlderVaultCopiesConfirmed()
            runCurrent()
        }
        coVerify(exactly = 0) { remove.invoke(any(), any()) }
    }

    @Test
    fun `copying displayed recovery material sends its exact secret to the clipboard use case`() = runTest {
        val getAccess = mockk<GetPortableVaultAccess>()
        val copy = mockk<CopyToClipboard>(relaxed = true)
        val access = legacyAccess()
        coEvery { getAccess.invoke() } returns Outcome.Success(access)
        val vm = newVm(
            userRepository = AcceptingUserRepository,
            getPortableVaultAccess = getAccess,
            copyToClipboard = copy,
        )

        vm.revealRecovery()
        runCurrent()
        vm.onPortableVaultRecoveryCopyClicked()
        runCurrent()

        coVerify(exactly = 1) { copy.invoke(access.recoveryPassword) }
        assertEquals("Recovery secret copied", vm.userMessages.receive())
    }

    @Test
    fun `the previous password goes to the clipboard only while it is displayed`() = runTest {
        val access = mockk<GetPortableVaultAccess>()
        val copy = mockk<CopyToClipboard>(relaxed = true)
        val vm = newVm(AcceptingUserRepository, getPortableVaultAccess = access, copyToClipboard = copy)
        val previous = legacyAccess().recoveryPassword
        for (status in listOf(PortableVaultStatus.UpgradePending, PortableVaultStatus.NeedsP12)) {
            coEvery { access.invoke() } returns Outcome.Success(phraseAccess().copy(status = status))
            vm.revealRecovery()
            runCurrent()
            vm.onPreviousRecoveryPasswordCopyClicked()
            runCurrent()
            assertEquals("Recovery secret copied", vm.userMessages.tryReceive().getOrNull())
            vm.onPortableVaultDialogDismissed()
            vm.onPreviousRecoveryPasswordCopyClicked()
            runCurrent()
            assertNull(vm.userMessages.tryReceive().getOrNull())
        }
        coVerify(exactly = 2) { copy.invoke(previous) }
        coVerify(exactly = 2) { copy.invoke(any()) }
    }

    @Test
    fun `copying the proposed phrase does not commit it and dismissal disables copying`() = runTest {
        val copy = mockk<CopyToClipboard>(relaxed = true)
        val vm = newVm(
            userRepository = AcceptingUserRepository,
            getPortableVaultAccess = GetPortableVaultAccess(vault),
            upgradePortableVaultRecovery = UpgradePortableVaultRecovery(vault, vaultMessages),
            copyToClipboard = copy,
        )
        vm.revealRecovery()
        runCurrent()
        vm.onPortableVaultRecoveryUpgradeClicked()
        runCurrent()
        vm.onPortableVaultRecoveryCopyClicked()
        runCurrent()

        coVerify(exactly = 1) { copy.invoke(vault.proposal.phrase) }
        assertEquals("Recovery secret copied", vm.userMessages.tryReceive().getOrNull())
        assertTrue(vm.recoveryProposal.value === vault.proposal)
        assertEquals(0, vault.upgrades)
        assertEquals(legacyAccess(), vault.stored)

        vm.onPortableVaultDialogDismissed()
        vm.onPortableVaultRecoveryCopyClicked()
        runCurrent()
        coVerify(exactly = 1) { copy.invoke(any()) }
        assertNull(vm.userMessages.tryReceive().getOrNull())
        assertNull(vm.recoveryProposal.value)
        assertEquals(0, vault.upgrades)
    }

    @Test
    fun `an upgrade hides both secrets until the confirmed change is read back`() = runTest {
        val vm = startUpgrade()
        assertNull(vm.recoveryProposal.value)
        assertNull(vm.portableVaultAccess.value)
        assertTrue(vm.isUpgradingRecovery.value)
        val read = vault.gateNextRead()
        vault.upgrade.complete(Outcome.Success(phraseAccess()))
        runCurrent()
        assertEquals(2, vault.reads)
        assertNull(vm.portableVaultAccess.value)
        assertTrue(vm.isUpgradingRecovery.value)
        read.complete(Outcome.Success(vault.stored))
        runCurrent()
        assertEquals(phraseAccess(), vm.portableVaultAccess.value)
        assertTrue(vm.portableVaultDialogVisible.value)
        assertFalse(vm.isUpgradingRecovery.value)
        assertEquals(1, vault.upgrades)
        assertUpgradeMessage(vm, success = true)
    }

    @Test
    fun `a failure before the record changes shows the original password after a fresh read`() = runTest {
        val vm = startUpgrade()
        vault.upgrade.complete(Outcome.Error("Recovery upgrade failed", TestFailure))
        runCurrent()
        assertEquals(2, vault.reads)
        assertEquals(legacyAccess(), vm.portableVaultAccess.value)
        assertNull(vm.recoveryProposal.value)
        assertEquals("Recovery upgrade failed", vm.recoveryUpgradeError.value)
        assertUpgradeMessage(vm, success = false)
    }

    @Test
    fun `a failed confirmation reads the actual record and offers to finish a pending upgrade`() = runTest {
        val vm = startUpgrade()
        val pending = phraseAccess().copy(status = PortableVaultStatus.UpgradePending)
        val read = vault.gateNextRead()
        vault.upgrade.complete(Outcome.Error("Recovery upgrade failed", TestFailure))
        runCurrent()
        assertEquals(2, vault.reads)
        assertNull(vm.portableVaultAccess.value)
        assertNull(vm.recoveryProposal.value)
        read.complete(Outcome.Success(pending))
        runCurrent()
        assertEquals(pending, vm.portableVaultAccess.value)
        assertEquals("Recovery upgrade failed", vm.recoveryUpgradeError.value)
        assertUpgradeMessage(vm, success = false)
        vm.onPortableVaultRecoveryUpgradeClicked()
        runCurrent()
        assertTrue(vm.recoveryProposal.value?.phrase == pending.recoveryPassword)
        assertEquals(2, vault.proposals)
        assertEquals(1, vault.upgrades)
    }

    @Test
    fun `a failed proposal reads back a conversion that already finished and shows the error`() = runTest {
        val vm = recoveryVm()
        val old = vault.gateNextRead()
        vm.revealRecovery()
        old.complete(Outcome.Success(legacyAccess().copy(status = PortableVaultStatus.NeedsP12)))
        runCurrent()
        assertEquals(PortableVaultStatus.NeedsP12, vm.portableVaultAccess.value?.status)
        vault.proposalGate = CompletableDeferred()
        vm.onPortableVaultRecoveryUpgradeClicked()
        runCurrent()
        val read = vault.gateNextRead()
        vault.proposalGate!!.complete(Outcome.Error("Recovery upgrade failed", TestFailure))
        runCurrent()
        assertEquals(2, vault.reads)
        assertNull(vm.portableVaultAccess.value)
        assertTrue(vm.isUpgradingRecovery.value)
        val converted = legacyAccess().copy(status = PortableVaultStatus.Ready)
        read.complete(Outcome.Success(converted))
        runCurrent()
        assertEquals(converted, vm.portableVaultAccess.value)
        assertEquals("Recovery upgrade failed", vm.recoveryUpgradeError.value)
        assertEquals("Recovery upgrade failed", vm.userMessages.receive())
        assertTrue(rootMessages().isEmpty())
        assertNull(vm.recoveryProposal.value)
        assertEquals(0, vault.upgrades)
    }

    @Test
    fun `cancel drops the proposed phrase and a late confirmation does nothing`() = runTest {
        val vm = proposeUpgrade()
        vm.onPortableVaultDialogDismissed()
        vm.onPortableVaultRecoveryUpgradeConfirmed()
        runCurrent()
        assertNull(vm.recoveryProposal.value)
        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)
        assertEquals(0, vault.upgrades)
        assertEquals(legacyAccess(), vault.stored)
    }

    @Test
    fun `locking drops a proposal and requires the master password again`() = runTest {
        val vm = proposeUpgrade()
        sessionLock.update()
        runCurrent()
        vm.onPortableVaultAccessClicked()
        vm.onPortableVaultRecoveryUpgradeClicked()
        vm.onPortableVaultRecoveryUpgradeConfirmed()
        runCurrent()
        assertTrue(vm.pendingRecoveryReveal.value)
        assertNull(vm.recoveryProposal.value)
        assertNull(vm.portableVaultAccess.value)
        assertEquals(1, vault.proposals)
        assertEquals(0, vault.upgrades)
    }

    @Test
    fun `a late proposal cannot appear after the dialog is reopened`() = runTest {
        val vm = recoveryVm()
        vm.revealRecovery()
        runCurrent()
        vault.proposalGate = CompletableDeferred()
        vm.onPortableVaultRecoveryUpgradeClicked()
        runCurrent()
        vm.onPortableVaultDialogDismissed()
        vm.revealRecovery()
        runCurrent()
        vault.proposalGate!!.complete(Outcome.Success(vault.proposal))
        runCurrent()
        assertNull(vm.recoveryProposal.value)
        assertEquals(legacyAccess(), vm.portableVaultAccess.value)
        assertEquals(0, vault.upgrades)
    }

    @Test
    fun `dismissing during the read after confirmation discards its result`() = runTest {
        val vm = startUpgrade()
        val read = vault.gateNextRead()
        vault.upgrade.complete(Outcome.Success(phraseAccess()))
        runCurrent()
        assertEquals(2, vault.reads)
        vm.onPortableVaultDialogDismissed()
        read.complete(Outcome.Success(vault.stored))
        runCurrent()
        assertNull(vm.portableVaultAccess.value)
        assertNull(vm.recoveryProposal.value)
        assertFalse(vm.portableVaultDialogVisible.value)
        assertUpgradeMessage(vm, success = true)
    }

    @Test
    fun `dismissing while checking a failed commit still reports it once`() = runTest {
        val vm = startUpgrade()
        val read = vault.gateNextRead()
        vault.upgrade.complete(Outcome.Error("Upgrade failed", TestFailure))
        runCurrent()
        assertEquals(2, vault.reads)
        vm.onPortableVaultDialogDismissed()
        runCurrent()
        assertNull(vm.userMessages.tryReceive().getOrNull())
        read.complete(Outcome.Success(phraseAccess()))
        runCurrent()
        assertNull(vm.userMessages.tryReceive().getOrNull())
        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)
        assertUpgradeMessage(vm, success = false)
    }

    @Test
    fun `a failed commit is reported at the root and Settings reports only the failed read`() = runTest {
        val vm = startUpgrade()
        val read = vault.gateNextRead()
        vault.upgrade.complete(Outcome.Error("Upgrade failed", TestFailure))
        runCurrent()
        read.complete(Outcome.Error("Read failed", TestFailure))
        runCurrent()
        assertEquals("Read failed", vm.userMessages.tryReceive().getOrNull())
        assertUpgradeMessage(vm, success = false)
        assertNull(vm.userMessages.tryReceive().getOrNull())
        assertFalse(vm.portableVaultDialogVisible.value)
        assertNull(vm.portableVaultAccess.value)
    }

    @Test
    fun `a failed read after confirmation never restores stale access`() = runTest {
        val vm = startUpgrade()
        val read = vault.gateNextRead()
        vault.upgrade.complete(Outcome.Success(phraseAccess()))
        runCurrent()
        read.complete(Outcome.Error("Read failed", TestFailure))
        runCurrent()
        assertNull(vm.portableVaultAccess.value)
        assertNull(vm.recoveryProposal.value)
        assertFalse(vm.portableVaultDialogVisible.value)
        assertEquals("Read failed", vm.userMessages.receive())
        assertUpgradeMessage(vm, success = true)
    }

    @Test
    fun `revealing the recovery phrase asks for the master password before reading anything`() = runTest {
        val getAccess = mockk<GetPortableVaultAccess>()
        coEvery { getAccess.invoke() } returns Outcome.Success(legacyAccess())
        val vm = newVm(userRepository = AcceptingUserRepository, getPortableVaultAccess = getAccess)

        vm.onPortableVaultAccessClicked()
        runCurrent()

        assertTrue(vm.pendingRecoveryReveal.value)
        assertFalse(vm.portableVaultDialogVisible.value)
        assertNull(vm.portableVaultAccess.value)
        coVerify(exactly = 0) { getAccess.invoke() }
    }

    /** A wrong password keeps the prompt up and still never reaches the use case. */
    @Test
    fun `a wrong master password reveals nothing and says so`() = runTest {
        val getAccess = mockk<GetPortableVaultAccess>()
        coEvery { getAccess.invoke() } returns Outcome.Success(legacyAccess())
        val vm = newVm(getPortableVaultAccess = getAccess)

        vm.onPortableVaultAccessClicked()
        vm.onRecoveryPasswordEntered("not-the-master-password")
        runCurrent()

        assertEquals("That is not your master password.", vm.recoveryPasswordError.value)
        assertTrue(vm.pendingRecoveryReveal.value)
        assertNull(vm.portableVaultAccess.value)
        coVerify(exactly = 0) { getAccess.invoke() }
    }

    @Test
    fun `the right master password closes the prompt and reveals the phrase`() = runTest {
        val getAccess = mockk<GetPortableVaultAccess>()
        val access = legacyAccess()
        coEvery { getAccess.invoke() } returns Outcome.Success(access)
        val vm = newVm(userRepository = AcceptingUserRepository, getPortableVaultAccess = getAccess)

        vm.revealRecovery()
        runCurrent()

        assertFalse(vm.pendingRecoveryReveal.value)
        assertNull(vm.recoveryPasswordError.value)
        assertEquals(access, vm.portableVaultAccess.value)
        assertTrue(vm.portableVaultDialogVisible.value)
    }

    /** Dismissing the prompt is not a way past it. */
    @Test
    fun `dismissing the prompt leaves the phrase unread`() = runTest {
        val getAccess = mockk<GetPortableVaultAccess>()
        coEvery { getAccess.invoke() } returns Outcome.Success(legacyAccess())
        val vm = newVm(userRepository = AcceptingUserRepository, getPortableVaultAccess = getAccess)

        vm.onPortableVaultAccessClicked()
        vm.onRecoveryPasswordDismissed()
        vm.onRecoveryPasswordEntered(MASTER_PASSWORD)
        runCurrent()

        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)
        coVerify(exactly = 0) { getAccess.invoke() }
    }

    private fun recoveryVm(userRepository: UserRepository = AcceptingUserRepository) = newVm(
        userRepository = userRepository,
        getPortableVaultAccess = GetPortableVaultAccess(vault),
        upgradePortableVaultRecovery = UpgradePortableVaultRecovery(vault, vaultMessages),
    )

    private fun TestScope.startVerification(password: String = MASTER_PASSWORD): SettingsViewModel {
        val vm = recoveryVm(verifier)
        vm.onPortableVaultAccessClicked()
        vm.onRecoveryPasswordEntered(password)
        runCurrent()
        assertEquals(1, verifier.calls)
        return vm
    }

    @Test
    fun `dismissing during verification prevents a late recovery read`() = runTest {
        val vm = startVerification()
        vm.onRecoveryPasswordDismissed()
        assertTrue(verifier.job.isCancelled)
        verifier.release()
        runCurrent()

        assertEquals(0, vault.reads)
        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)
        assertFalse(vm.pendingRecoveryReveal.value)
    }

    @Test
    fun `the recovery prompt ignores a second submit and can still dismiss a pending read`() = runTest {
        val read = vault.gateNextRead()
        val vm = startVerification()
        verifier.release()
        runCurrent()
        assertEquals(1, vault.reads)
        assertTrue(vm.pendingRecoveryReveal.value)

        vm.onRecoveryPasswordEntered(MASTER_PASSWORD)
        runCurrent()
        assertEquals(1, verifier.calls)
        assertEquals(1, vault.reads)

        vm.onRecoveryPasswordDismissed()
        read.complete(Outcome.Success(phraseAccess()))
        runCurrent()

        assertFalse(vm.pendingRecoveryReveal.value)
        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)
    }

    @Test
    fun `reopening the prompt discards the old read and allows a fresh reveal`() = runTest {
        val read = vault.gateNextRead()
        val vm = recoveryVm()
        vm.revealRecovery()
        runCurrent()
        assertEquals(1, vault.reads)
        assertTrue(vm.pendingRecoveryReveal.value)

        vm.onRecoveryPasswordDismissed()
        vm.onPortableVaultAccessClicked()
        read.complete(Outcome.Success(phraseAccess()))
        runCurrent()

        assertTrue(vm.pendingRecoveryReveal.value)
        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)

        vm.onRecoveryPasswordEntered(MASTER_PASSWORD)
        runCurrent()
        assertEquals(2, vault.reads)
        assertEquals(legacyAccess(), vm.portableVaultAccess.value)
        assertTrue(vm.portableVaultDialogVisible.value)
        assertFalse(vm.pendingRecoveryReveal.value)
    }

    @Test
    fun `a late wrong password leaves the reopened recovery prompt free of errors`() = runTest {
        val vm = startVerification("wrong")
        vm.onRecoveryPasswordDismissed()
        vm.onPortableVaultAccessClicked()
        verifier.release()
        runCurrent()

        assertTrue(vm.pendingRecoveryReveal.value)
        assertNull(vm.recoveryPasswordError.value)
        assertEquals(0, vault.reads)
    }

    @Test
    fun `a replaced recovery read fails silently`() = runTest {
        val read = vault.gateNextRead()
        val vm = recoveryVm()
        vm.revealRecovery()
        runCurrent()
        assertEquals(1, vault.reads)
        assertTrue(vm.pendingRecoveryReveal.value)

        vm.onRecoveryPasswordDismissed()
        vm.onPortableVaultAccessClicked()
        read.complete(Outcome.Error("Read failed", TestFailure))
        runCurrent()

        assertTrue(vm.pendingRecoveryReveal.value)
        assertNull(vm.userMessages.tryReceive().getOrNull())
        vm.onRecoveryPasswordEntered(MASTER_PASSWORD)
        runCurrent()
        assertEquals(legacyAccess(), vm.portableVaultAccess.value)
        assertTrue(vm.portableVaultDialogVisible.value)
        assertFalse(vm.pendingRecoveryReveal.value)
    }

    @Test
    fun `submitting twice during recovery verification reveals once`() = runTest {
        val vm = startVerification()
        vm.onRecoveryPasswordEntered(MASTER_PASSWORD)
        runCurrent()
        verifier.release()
        runCurrent()

        assertEquals(1, verifier.calls)
        assertEquals(1, vault.reads)
        assertEquals(legacyAccess(), vm.portableVaultAccess.value)
        assertTrue(vm.portableVaultDialogVisible.value)
    }

    @Test
    fun `a wrong recovery password can be retried in the same prompt`() = runTest {
        val read = vault.gateNextRead()
        val vm = recoveryVm()
        vm.onPortableVaultAccessClicked()
        vm.onRecoveryPasswordEntered("wrong")
        runCurrent()
        assertEquals("That is not your master password.", vm.recoveryPasswordError.value)
        assertEquals(0, vault.reads)

        vm.onRecoveryPasswordEntered(MASTER_PASSWORD)
        runCurrent()

        assertNull(vm.recoveryPasswordError.value)
        assertTrue(vm.pendingRecoveryReveal.value)
        read.complete(Outcome.Success(legacyAccess()))
        runCurrent()
        assertFalse(vm.pendingRecoveryReveal.value)
        assertTrue(vm.portableVaultDialogVisible.value)
        assertEquals(legacyAccess(), vm.portableVaultAccess.value)
    }

    @Test
    fun `an idle lock during verification prevents a late recovery read`() = runTest {
        val vm = startVerification()
        sessionLock.update()
        runCurrent()
        val promptAfterLock = vm.pendingRecoveryReveal.value
        verifier.release()
        runCurrent()

        assertEquals(0, vault.reads)
        assertFalse(promptAfterLock)
        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)
    }

    @Test
    fun `an idle lock discards a recovery read in progress`() = runTest {
        val read = vault.gateNextRead()
        val vm = recoveryVm()
        vm.revealRecovery()
        runCurrent()
        assertEquals(1, vault.reads)

        sessionLock.update()
        runCurrent()
        read.complete(Outcome.Success(phraseAccess()))
        runCurrent()

        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)
        assertFalse(vm.pendingRecoveryReveal.value)
    }

    @Test
    fun `an idle lock closes the recovery dialog and clears the secret`() = runTest {
        val vm = recoveryVm()
        vm.revealRecovery()
        runCurrent()
        assertTrue(vm.portableVaultDialogVisible.value)
        assertEquals(legacyAccess(), vm.portableVaultAccess.value)

        sessionLock.update()
        runCurrent()

        assertFalse(vm.portableVaultDialogVisible.value)
        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.pendingRecoveryReveal.value)
    }

    private fun TestScope.proposeUpgrade(): SettingsViewModel {
        val vm = recoveryVm()
        vm.revealRecovery()
        runCurrent()
        assertTrue(vm.portableVaultDialogVisible.value)
        assertEquals(legacyAccess(), vm.portableVaultAccess.value)
        vm.onPortableVaultRecoveryUpgradeClicked()
        runCurrent()
        assertEquals(1, vault.proposals)
        assertEquals(0, vault.upgrades)
        assertTrue(vm.recoveryProposal.value === vault.proposal)
        assertNull(vm.portableVaultAccess.value)
        return vm
    }

    private fun TestScope.startUpgrade(): SettingsViewModel {
        val vm = proposeUpgrade()
        vm.onPortableVaultRecoveryUpgradeConfirmed()
        assertNull(vm.recoveryProposal.value)
        assertNull(vm.portableVaultAccess.value)
        runCurrent()
        assertEquals(1, vault.upgrades)
        return vm
    }

    private fun TestScope.rootMessages(): List<String> {
        val root = SessionLockViewModel(RecordUserActivity(UserActivityClock()), ObserveSessionLock(sessionLock), vaultMessages)
        val received = mutableListOf<String>()
        backgroundScope.launch { root.vaultMessages.toList(received) }
        runCurrent()
        return received
    }

    private fun TestScope.assertUpgradeMessage(vm: SettingsViewModel, success: Boolean) {
        val expected = if (success) {
            "Recovery phrase upgraded for work."
        } else {
            "The recovery phrase upgrade for work did not finish. Open Portable Vault Recovery to check."
        }
        assertEquals(listOf(expected), rootMessages())
        assertNull(vm.userMessages.tryReceive().getOrNull())
    }

    private fun TestScope.finishUpgradeAfterClose(vm: SettingsViewModel) {
        val visibleBeforeCompletion = vm.portableVaultDialogVisible.value
        val accessBeforeCompletion = vm.portableVaultAccess.value
        vault.upgrade.complete(Outcome.Success(phraseAccess()))
        runCurrent()

        assertEquals(phraseAccess(), vault.stored)
        assertFalse(visibleBeforeCompletion)
        assertNull(accessBeforeCompletion)
        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)
        assertUpgradeMessage(vm, success = true)
    }

    @Test
    fun `clearing Settings during a successful commit reports success at the navigation root`() = runTest {
        val vm = startUpgrade()
        val store = ViewModelStore().apply { put("settings", vm) }
        vm.onSettingsLeft()
        store.clear()
        vault.upgrade.complete(Outcome.Success(phraseAccess()))
        runCurrent()

        assertTrue(vault.upgradeFinished)
        assertUpgradeMessage(vm, success = true)
        assertEquals(1, vault.reads)
        assertNull(vm.portableVaultAccess.value)
    }

    @Test
    fun `locking and clearing Settings during a failed commit warns at the root without the phrase`() = runTest {
        val vm = startUpgrade()
        val store = ViewModelStore().apply { put("settings", vm) }
        sessionLock.update()
        runCurrent()
        store.clear()
        vault.upgrade.complete(Outcome.Error(vault.proposal.phrase, TestFailure))
        runCurrent()

        assertTrue(vault.upgradeFinished)
        assertUpgradeMessage(vm, success = false)
        assertNull(vm.recoveryProposal.value)
        assertEquals(1, vault.reads)
    }

    @Test
    fun `an upgrade while another screen is on top reports once at the root`() = runTest {
        val vm = startUpgrade()
        vm.onSettingsLeft()
        finishUpgradeAfterClose(vm)
        assertEquals(1, vault.reads)
    }

    @Test
    fun `clearing Settings during refresh cannot lose or repeat the failed commit message`() = runTest {
        val vm = startUpgrade()
        val store = ViewModelStore().apply { put("settings", vm) }
        val read = vault.gateNextRead()
        vault.upgrade.complete(Outcome.Error("Upgrade failed", TestFailure))
        runCurrent()
        assertEquals(2, vault.reads)
        store.clear()
        read.complete(Outcome.Success(phraseAccess()))
        runCurrent()
        assertUpgradeMessage(vm, success = false)
        assertNull(vm.portableVaultAccess.value)
        assertNull(vm.recoveryUpgradeError.value)
    }

    @Test
    fun `a dismissed upgrade finishes and announces the change without revealing the phrase`() = runTest {
        val vm = startUpgrade()
        vm.onPortableVaultDialogDismissed()
        runCurrent()
        finishUpgradeAfterClose(vm)
    }

    private fun TestScope.failUpgradeAfterClose(vm: SettingsViewModel) {
        vault.upgrade.complete(Outcome.Error("Upgrade failed", TestFailure))
        runCurrent()

        assertTrue(vault.upgradeFinished)
        assertUpgradeMessage(vm, success = false)
        assertNull(vm.recoveryProposal.value)
        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)
    }

    @Test
    fun `an upgrade failure after dismissal warns without reopening recovery`() = runTest {
        val vm = startUpgrade()
        vm.onPortableVaultDialogDismissed()
        runCurrent()
        failUpgradeAfterClose(vm)
    }

    @Test
    fun `a session lock leaves one success message at the root without revealing the phrase`() = runTest {
        val vm = startUpgrade()
        sessionLock.update()
        runCurrent()
        finishUpgradeAfterClose(vm)
    }

    @Test
    fun `a session lock leaves one failure message at the root without revealing the phrase`() = runTest {
        val vm = startUpgrade()
        sessionLock.update()
        runCurrent()
        failUpgradeAfterClose(vm)
    }

    @Test
    fun `a fresh reveal waits for the upgrade before reading the secret`() = runTest {
        val vm = startUpgrade()
        vm.onPortableVaultDialogDismissed()
        val read = vault.gateNextRead()
        vm.revealRecovery()
        runCurrent()

        assertEquals(1, vault.reads, "only the original reveal may have read the legacy password")
        assertTrue(vm.pendingRecoveryReveal.value)
        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)

        vault.upgrade.complete(Outcome.Success(phraseAccess()))
        runCurrent()

        assertEquals(2, vault.reads)
        assertTrue(vm.pendingRecoveryReveal.value)
        assertNull(vm.portableVaultAccess.value)
        assertFalse(vm.portableVaultDialogVisible.value)
        read.complete(Outcome.Success(vault.stored))
        runCurrent()
        assertEquals(phraseAccess(), vm.portableVaultAccess.value)
        assertTrue(vm.portableVaultDialogVisible.value)
        assertFalse(vm.pendingRecoveryReveal.value)
        assertUpgradeMessage(vm, success = true)
    }

    @Test
    fun `a second tap during an upgrade starts no second upgrade`() = runTest {
        val vm = startUpgrade()
        vm.onPortableVaultRecoveryUpgradeConfirmed()
        vm.onPortableVaultRecoveryUpgradeClicked()
        runCurrent()
        vault.upgrade.complete(Outcome.Success(phraseAccess()))
        runCurrent()

        assertEquals(1, vault.upgrades)
        assertEquals(phraseAccess(), vm.portableVaultAccess.value)
        assertUpgradeMessage(vm, success = true)
    }

    // ---------------------------------------------------------- biometric unlock

    /**
     * The switch does not follow the finger on the way ON.
     *
     * Enrolment makes a second copy of the master password, so it may only happen at a moment the
     * user has just proved they know it — and on a screen inside an already-unlocked session, the
     * only way to establish that is to ask. A switch that flipped on tap and back on failure would
     * be reporting an enrolment that does not exist.
     */
    @Test
    fun `turning it on asks for the master password instead of enrolling`() = runTest {
        val vm = newVm()
        runCurrent()

        vm.onBiometricUnlockToggled(true)
        runCurrent()

        assertTrue(vm.biometricPasswordDialogVisible.value)
        assertFalse(vm.biometricUnlock.value.enrolled, "nothing is enrolled until the password is confirmed")
        assertTrue(biometricUnlock.enableCalls.isEmpty())
    }

    @Test
    fun `a confirmed master password enrols and closes the dialog`() = runTest {
        val vm = newVm()
        runCurrent()

        vm.onBiometricUnlockToggled(true)
        vm.onBiometricPasswordChanged("master")
        vm.onBiometricEnrollConfirmed()
        runCurrent()

        assertEquals(listOf("mia" to "master"), biometricUnlock.enableCalls)
        assertTrue(vm.biometricUnlock.value.enrolled)
        assertFalse(vm.biometricPasswordDialogVisible.value)
        assertEquals("", vm.biometricPassword.value, "the master password must not outlive the enrolment")
        assertEquals("Biometric unlock turned on", vm.userMessages.receive())
    }

    @Test
    fun `a rejected master password keeps the dialog up with the reason`() = runTest {
        val vm = newVm()
        runCurrent()

        vm.onBiometricUnlockToggled(true)
        vm.onBiometricPasswordChanged("wrong")
        vm.onBiometricEnrollConfirmed()
        runCurrent()

        assertTrue(vm.biometricPasswordDialogVisible.value, "the user has to be able to read why and retry")
        assertEquals("Password is incorrect", vm.biometricUnlockError.value)
        assertFalse(vm.biometricUnlock.value.enrolled)
    }

    /** Destroying a secret needs no proof of anything; only creating one does. */
    @Test
    fun `turning it off disables without asking for a password`() = runTest {
        biometricUnlock.enrolled = true
        val vm = newVm()
        runCurrent()
        assertTrue(vm.biometricUnlock.value.enrolled)

        vm.onBiometricUnlockToggled(false)
        runCurrent()

        assertEquals(listOf("mia"), biometricUnlock.disableCalls)
        assertFalse(vm.biometricUnlock.value.enrolled)
        assertFalse(vm.biometricPasswordDialogVisible.value)
        assertEquals("Biometric unlock turned off", vm.userMessages.receive())
    }

    /**
     * The repository retires the enrolment as part of a successful change — the wrapped copy holds
     * the password that was just replaced. The switch has to say so, or it keeps claiming an
     * enrolment that no longer exists.
     */
    @Test
    fun `a successful master password change turns the switch off`() = runTest {
        biometricUnlock.enrolled = true
        val repository = GatedUserRepository()
        val vm = newVm(repository)
        runCurrent()
        assertTrue(vm.biometricUnlock.value.enrolled)

        vm.typeAcceptablePasswords()
        vm.onChangePasswordClicked()
        runCurrent()
        repository.finish(Outcome.Success(AppUser.LoggedIn("mia", Password(hash = "h", salt = "s"))))
        runCurrent()

        assertFalse(vm.biometricUnlock.value.enrolled)
    }

    /** Hardware that will never have a sensor gets no row at all, rather than one that cannot move. */
    @Test
    fun `the row is withheld entirely on hardware with no sensor`() = runTest {
        biometricUnlock.availability = BiometricAvailability.NoHardware
        val vm = newVm()
        runCurrent()

        assertFalse(vm.biometricUnlock.value.offerable)
    }

    /** Every other unavailable state is something the user can fix, so the row stays and explains. */
    @Test
    fun `the row stays when the device simply has no biometric registered`() = runTest {
        biometricUnlock.availability = BiometricAvailability.NotEnrolled
        val vm = newVm()
        runCurrent()

        assertTrue(vm.biometricUnlock.value.offerable)
        assertFalse(vm.biometricUnlock.value.canUnlock)
    }

    /**
     * Same staleness rule the clipboard toggle has: a user who reaches the switch before the stored
     * value lands must not have their choice overwritten by the value that was stored before it.
     *
     * Only [BiometricUnlockState.enrolled] is stale-able, though. The device's availability is not
     * something the switch can change, and discarding it here would leave the row hidden for the
     * rest of the screen's life on the strength of one early tap.
     */
    @Test
    fun `a stored enrolment arriving after the user turns it off does not undo their choice`() = runTest {
        biometricUnlock.enrolled = true
        val vm = newVm()

        // Before runCurrent, so the startup read has not landed yet.
        vm.onBiometricUnlockToggled(false)
        runCurrent()

        assertFalse(vm.biometricUnlock.value.enrolled)
        assertEquals(listOf("mia"), biometricUnlock.disableCalls)
        assertTrue(vm.biometricUnlock.value.offerable, "the device fact from the late read still applies")
    }
}

/**
 * The change use case refuses a blank or weak new password before the repository sees it, so the
 * tests that exercise the repository have to type something it would accept first.
 */
private fun SettingsViewModel.typeAcceptablePasswords() {
    onOldPasswordChanged(MASTER_PASSWORD)
    onNewPasswordChanged(NEW_PASSWORD)
    onConfirmNewPasswordChanged(NEW_PASSWORD)
}

private fun SettingsViewModel.assertPasswordFields(old: String, new: String, confirmation: String = new) {
    assertEquals(old, oldPassword.value)
    assertEquals(new, newPassword.value)
    assertEquals(confirmation, confirmNewPassword.value)
}

/** Takes the reveal through its master-password gate, which every later step is behind. */
private fun SettingsViewModel.revealRecovery() {
    onPortableVaultAccessClicked()
    onRecoveryPasswordEntered(MASTER_PASSWORD)
}

private const val MASTER_PASSWORD = "old-master-password"
private const val NEW_PASSWORD = "correct-horse-battery-staple"

private fun legacyAccess() = PortableVaultAccess(
    profileDirectory = "/tmp/profile",
    pkcs12Path = "/tmp/profile/legacy.recovery.p12",
    certificatePath = "/tmp/profile/legacy.recovery.crt",
    vaultPath = "/tmp/vault.cms",
    recoveryPassword = "K5M75bFE9Vqapxvt_KiOv0_9k7tKEtQJ1-aNSkN0KpQ",
    recoveryFormat = PortableVaultRecoveryFormat.LegacyBase64Url,
    status = PortableVaultStatus.Ready,
)

private fun phraseAccess() = legacyAccess().copy(
    recoveryPassword = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    recoveryFormat = PortableVaultRecoveryFormat.Bip39English24,
    previousRecoveryPassword = legacyAccess().recoveryPassword,
)

private class GatedVerifier : UserRepository by UnusedUserRepository {
    private val gate = CompletableDeferred<Unit>()
    lateinit var job: Job
        private set
    var calls = 0
        private set

    override suspend fun verifyMasterPassword(username: String, password: String): Boolean {
        calls++
        job = currentCoroutineContext().job
        // Key derivation can finish even after the caller has cancelled verification.
        withContext(NonCancellable) { gate.await() }
        return password == MASTER_PASSWORD
    }

    fun release() = gate.complete(Unit)
}

private class GatedPortableVaultRepository : PortableVaultRepository {
    private var nextRead: CompletableDeferred<Outcome<PortableVaultAccess>>? = null
    val proposal = object : PortableVaultUpgradeProposal("work", phraseAccess().recoveryPassword) {}
    var proposals = 0
        private set
    var proposalGate: CompletableDeferred<Outcome<PortableVaultUpgradeProposal>>? = null
    val upgrade = CompletableDeferred<Outcome<PortableVaultAccess>>()
    var stored = legacyAccess()
        private set
    var reads = 0
        private set
    var upgrades = 0
        private set
    var upgradeFinished = false
        private set

    fun gateNextRead() = CompletableDeferred<Outcome<PortableVaultAccess>>().also { nextRead = it }

    override suspend fun getAccess(): Outcome<PortableVaultAccess> {
        reads++
        val read = nextRead ?: return Outcome.Success(stored)
        nextRead = null
        return withContext(NonCancellable) { read.await() }
    }

    override suspend fun proposeUpgrade(): Outcome<PortableVaultUpgradeProposal> {
        proposals++
        val gate = proposalGate ?: return Outcome.Success(proposal)
        return withContext(NonCancellable) { gate.await() }
    }

    override suspend fun commitUpgrade(proposal: PortableVaultUpgradeProposal): Outcome<Unit> {
        check(proposal === this.proposal)
        upgrades++
        // Keep this wait cancellable so the test detects an interrupted write.
        val result = upgrade.await()
        if (result is Outcome.Success) stored = result.value
        upgradeFinished = true
        return when (result) {
            is Outcome.Success -> Outcome.Success(Unit)
            is Outcome.Error -> result
        }
    }
}

private class FakeClipboardPreferences(var stored: ClipboardExpiry) : ClipboardPreferences {
    private var gate: CompletableDeferred<Unit>? = null
    private var reads = 0

    /** Parks the next read until [releaseFirstRead], modelling a slow store on a cold start. */
    fun gateFirstRead() {
        gate = CompletableDeferred()
    }

    fun releaseFirstRead() {
        gate?.complete(Unit)
    }

    override suspend fun getExpiry(): ClipboardExpiry {
        // The answer is fixed before the read parks, which is the whole point: a read already on
        // its way back carries the value as it was *then*. Re-reading the store on the way out
        // would quietly hand back the user's own change and prove nothing.
        val answer = stored
        if (reads++ == 0) gate?.await()
        return answer
    }

    override suspend fun setExpiry(expiry: ClipboardExpiry) {
        stored = expiry
    }
}

private class FakeThemePreferences(var stored: ThemeMode) : ThemePreferences {
    private var gate: CompletableDeferred<Unit>? = null
    private var reads = 0

    fun gateFirstRead() {
        gate = CompletableDeferred()
    }

    fun releaseFirstRead() {
        gate?.complete(Unit)
    }

    override suspend fun getMode(): ThemeMode {
        val answer = stored
        if (reads++ == 0) gate?.await()
        return answer
    }

    override suspend fun setMode(mode: ThemeMode) {
        stored = mode
    }
}

/**
 * A change that does not answer until the test says so — the several seconds of Argon2id the real
 * one costs, compressed to the one property the dialog cares about.
 */
private class GatedUserRepository : UserRepository {
    var calls = 0
        private set

    private var outcome = CompletableDeferred<Outcome<AppUser>>()

    fun finish(result: Outcome<AppUser>) {
        outcome.complete(result)
    }

    override suspend fun verifyMasterPassword(username: String, password: String): Boolean = false

    override suspend fun changeUserPassword(oldPassword: String, newPassword: String): Outcome<AppUser> {
        calls++
        return outcome.await()
    }

    override suspend fun signup(username: String, password: String): Outcome<AppUser> = unsupported()
    override suspend fun login(username: String, password: String): Outcome<AppUser> = unsupported()
    override suspend fun bioLogin(username: String): Outcome<AppUser> = unsupported()
    override suspend fun logout() = unsupported()

    private fun unsupported(): Nothing =
        throw UnsupportedOperationException("these tests only exercise the password change")
}

private object TestFailure : Failure.FeatureFailure()

/** The use case upserts whatever a successful change returns; nothing here reads it back. */
private object RecordingUserPreferences : UserPreferences {
    var upserted: AppUser? = null
        private set

    override suspend fun upsert(user: AppUser) {
        upserted = user
    }

    /** SetBiometricUnlock resolves the account it enrols from here rather than from its caller. */
    override suspend fun getUser(): AppUser = AppUser.LoggedIn("mia", Password(hash = "h", salt = "s"))
    override suspend fun getStoredCredentials(username: String): Password? = unsupported()
    override suspend fun getUserState(): UserState? = unsupported()
    override suspend fun setUserState(state: UserState) = unsupported()
    override suspend fun getSessionId(): String = unsupported()
    override suspend fun clear() = unsupported()

    private fun unsupported(): Nothing =
        throw UnsupportedOperationException("these tests only exercise the password change")
}

private object UnusedUserRepository : UserRepository {
    override suspend fun signup(username: String, password: String): Outcome<AppUser> = unsupported()
    override suspend fun login(username: String, password: String): Outcome<AppUser> = unsupported()
    override suspend fun bioLogin(username: String): Outcome<AppUser> = unsupported()
    override suspend fun verifyMasterPassword(username: String, password: String): Boolean = false

    override suspend fun changeUserPassword(oldPassword: String, newPassword: String): Outcome<AppUser> =
        unsupported()

    override suspend fun logout() = unsupported()

    private fun unsupported(): Nothing =
        throw UnsupportedOperationException("these tests only exercise the clipboard setting")
}

/** [UnusedUserRepository] with the one answer the recovery gate needs: the master password is right. */
private object AcceptingUserRepository : UserRepository by UnusedUserRepository {
    override suspend fun verifyMasterPassword(username: String, password: String) = password == MASTER_PASSWORD
}

/**
 * Stands in for the whole platform stack behind biometric unlock. Only the two facts the settings
 * screen can observe are modelled — what the device can do, and whether this account is enrolled —
 * plus the one rule the screen must respect: nothing is enrolled unless the master password is
 * right, so [enable] can refuse.
 */
private class FakeBiometricUnlockRepository(
    var availability: BiometricAvailability = BiometricAvailability.Available,
) : BiometricUnlockRepository {
    var enrolled = false
    var acceptedPassword = "master"
    val enableCalls = mutableListOf<Pair<String, String>>()
    val disableCalls = mutableListOf<String>()

    override suspend fun biometricUnlockState(username: String) =
        BiometricUnlockState(availability = availability, enrolled = enrolled)

    override suspend fun biometricAvailability() = availability

    override suspend fun enable(username: String, password: String): Outcome<Unit> {
        enableCalls += username to password
        if (availability != BiometricAvailability.Available) {
            return Outcome.Error("Biometric unlock is unavailable on this device", AuthFailure.BioAuthUnavailable)
        }
        if (password != acceptedPassword) return Outcome.Error("Password is incorrect", AuthFailure.InvalidPassword)
        enrolled = true
        return Outcome.Success(Unit)
    }

    override suspend fun disable(username: String) {
        disableCalls += username
        enrolled = false
    }

    override suspend fun enrolmentOffered(username: String) = username in offered

    override suspend fun recordEnrolmentOffered(username: String) {
        offered += username
    }

    /** The settings toggle never consults this; it is here so the fake satisfies the contract. */
    private val offered = mutableSetOf<String>()
}

/** Only the version name and build number are read from it; the rest is filler the type requires. */
private val TEST_APP_INFORMATION = AppInformation(
    version = Version(name = "1.0.0", build = "0", additionalInfo = ""),
    versionCode = 6,
    id = "ai.passman",
    environment = Environment.PROD,
    debug = false,
    userHomeDir = "/tmp",
)
