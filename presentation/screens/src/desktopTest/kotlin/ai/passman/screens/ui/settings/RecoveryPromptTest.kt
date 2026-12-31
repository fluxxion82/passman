package ai.passman.screens.ui.settings

import ai.passman.design.util.formatDate
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.ListOlderVaultCopies
import ai.passman.domain.settings.RemoveOlderVaultCopies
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
import ai.passman.domain.user.models.BiometricUnlockState
import ai.passman.viewmodel.settings.SettingsViewModel
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.navigation.compose.rememberNavController
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.emptyFlow

@OptIn(ExperimentalTestApi::class)
class RecoveryPromptTest {
    @Test
    fun `the recovery prompt warns that the phrase and vault file are enough`() = runComposeUiTest {
        openRecoveryPrompt()

        onNodeWithText(
            "Enter your master password to see your recovery details. " +
                "Anyone with your phrase and vault file can open your vault.",
        ).assertIsDisplayed()
    }

    @Test
    fun `the recovery prompt does not claim the phrase alone opens the vault`() = runComposeUiTest {
        openRecoveryPrompt()

        onNodeWithText("Anyone holding it can open this vault", substring = true).assertDoesNotExist()
    }

    @Test
    fun `leaving Settings drops the proposed phrase without committing it`() = runComposeUiTest {
        val visible = mutableStateOf(true)
        val upgrade = mockk<UpgradePortableVaultRecovery>()
        val proposal = object : PortableVaultUpgradeProposal("work", "new phrase") {}
        coEvery { upgrade.propose() } returns Outcome.Success(proposal)
        val presenter = openRecoveryPrompt(upgrade) { visible.value }
        onNode(hasSetTextAction()).performTextInput("master")
        onNodeWithText("Continue").performClick()
        onNodeWithText("Upgrade to 24-word phrase").performScrollTo().performClick()
        onNodeWithText("new phrase").assertIsDisplayed()
        onNodeWithText("old password").assertDoesNotExist()
        onNodeWithText("I have saved this phrase").performScrollTo().assertIsDisplayed()
        runOnIdle { visible.value = false }
        onNodeWithText("new phrase").assertDoesNotExist()
        runOnIdle {
            assertNull(presenter.recoveryProposal.value)
            assertNull(presenter.portableVaultAccess.value)
            assertFalse(presenter.portableVaultDialogVisible.value)
        }
        coVerify(exactly = 0) { upgrade.commit(any()) }
    }

    @Test
    fun `older copies show what will be kept and report each result after confirmation`() = runComposeUiTest {
        val list = mockk<ListOlderVaultCopies>()
        val remove = mockk<RemoveOlderVaultCopies>()
        val eligible = OlderVaultCopy("vault.premigration.v2", OlderVaultFormat.SuiteFive, OlderVaultCopyStatus.Ready)
        val kept = OlderVaultCopy("vault.unreadable.other", OlderVaultFormat.PortableRsa, OlderVaultCopyStatus.Unreadable)
        val review = object : OlderVaultCopies("work", listOf(eligible, kept)) {}
        coEvery { list.invoke() } returns Outcome.Success(review)
        coEvery { remove.invoke(review, emptySet()) } returns Outcome.Success(
            listOf(eligible.copy(status = OlderVaultCopyStatus.Removed), kept),
        )
        openRecoveryPrompt(list = list, remove = remove)
        onNode(hasSetTextAction()).performTextInput("master")
        onNodeWithText("Continue").performClick()
        onNodeWithText("This cannot be undone.", substring = true).performScrollTo().assertIsDisplayed()
        onNodeWithText("Saving an entry normally replaces .bak.", substring = true).performScrollTo().assertIsDisplayed()
        onNodeWithText("Copies in backups are not affected.", substring = true).performScrollTo().assertIsDisplayed()
        onNodeWithText(eligible.name).performScrollTo().assertIsDisplayed()
        onNodeWithText("Vault protected by your master password").performScrollTo().assertIsDisplayed()
        onNodeWithText("Portable vault with a P12 file").performScrollTo().assertIsDisplayed()
        onNodeWithText(
            "Kept, could not be opened. It may be damaged, belong to another account, or its key file is missing.",
        ).performScrollTo().assertIsDisplayed()
        coVerify(exactly = 0) { remove.invoke(any(), any()) }
        onNodeWithText("Remove 1 file").performScrollTo().performClick()
        onNodeWithText("Removed", substring = true).performScrollTo().assertIsDisplayed()
        onNodeWithText(kept.name).performScrollTo().assertIsDisplayed()
        onNodeWithText("Remove 1 file").assertDoesNotExist()
        coVerify(exactly = 1) { remove.invoke(review, emptySet()) }
    }

    @Test
    fun `each copy with its own entries needs a separate choice and confirmation totals follow the choices`() = runComposeUiTest {
        val list = mockk<ListOlderVaultCopies>()
        val remove = mockk<RemoveOlderVaultCopies>()
        val date = 1_700_000_000_000L
        val first = OlderVaultCopy(
            "vault.premigration.v2", OlderVaultFormat.SuiteFive, OlderVaultCopyStatus.HasOwnEntries,
            modifiedAtMs = date, entryCount = 7, extraEntryCount = 2,
        )
        val second = first.copy(name = "vault.unreadable.second", modifiedAtMs = date + 86_400_000L, entryCount = 1, extraEntryCount = 1)
        val kept = first.copy(name = "vault.unreadable.other", status = OlderVaultCopyStatus.Changed, entryCount = 5, extraEntryCount = 4)
        val review = object : OlderVaultCopies("work", listOf(first, second, kept)) {}
        coEvery { list.invoke() } returns Outcome.Success(review)
        coEvery { remove.invoke(review, setOf(second.name)) } returns Outcome.Success(
            listOf(first.copy(status = OlderVaultCopyStatus.Kept), second.copy(status = OlderVaultCopyStatus.Removed), kept),
        )
        openRecoveryPrompt(list = list, remove = remove)
        onNode(hasSetTextAction()).performTextInput("master")
        onNodeWithText("Continue").performClick()
        onNodeWithText("${formatDate(date)} · 7 entries").performScrollTo().assertIsDisplayed()
        onNodeWithText("Kept, has 2 entries or versions that your current vault does not have").performScrollTo().assertIsDisplayed()
        onNodeWithText("Kept, has 1 entry or version that your current vault does not have").performScrollTo().assertIsDisplayed()
        onNodeWithText("for good", substring = true).assertDoesNotExist()
        onNodeWithText("Remove ${kept.name}").assertDoesNotExist()
        onNodeWithText("Remove ${first.name}").performScrollTo().performClick()
        onNodeWithText("Remove 1 file and lose up to 2 entries for good").performScrollTo().assertIsDisplayed()
        onNodeWithText("Remove ${second.name}").performScrollTo().performClick()
        onNodeWithText("Remove 2 files and lose up to 3 entries for good").performScrollTo().assertIsDisplayed()
        onNodeWithText("Remove ${first.name}").performScrollTo().performClick()
        coVerify(exactly = 0) { remove.invoke(any(), any()) }
        onNodeWithText("Remove 1 file and lose up to 1 entry for good").performScrollTo().performClick()
        onNodeWithText("Remove ${first.name}").assertDoesNotExist()
        onNodeWithText("Kept, the copy or your current password list changed").performScrollTo().assertIsDisplayed()
        onNodeWithText("Kept, has 2 entries or versions that your current vault does not have").performScrollTo().assertIsDisplayed()
        coVerify(exactly = 1) { remove.invoke(review, setOf(second.name)) }
    }

    @Test
    fun `a running removal survives recreating Settings with the same view model`() = runComposeUiTest {
        val list = mockk<ListOlderVaultCopies>()
        val remove = mockk<RemoveOlderVaultCopies>()
        val item = OlderVaultCopy("vault.premigration.v2", OlderVaultFormat.SuiteFive, OlderVaultCopyStatus.Ready)
        val review = object : OlderVaultCopies("work", listOf(item)) {}
        val result = CompletableDeferred<Outcome<List<OlderVaultCopy>>>()
        coEvery { list.invoke() } returns Outcome.Success(review)
        coEvery { remove.invoke(review, emptySet()) } coAnswers { result.await() }
        val visible = mutableStateOf(true)
        val presenter = openRecoveryPrompt(list = list, remove = remove, visible = { visible.value })
        onNode(hasSetTextAction()).performTextInput("master")
        onNodeWithText("Continue").performClick()
        onNodeWithText("Remove 1 file").performScrollTo().performClick()
        onNodeWithText("Removing copies…").assertIsDisplayed()
        runOnIdle { visible.value = false }
        runOnIdle {
            assertTrue(presenter.removingOlderVaultCopies.value)
            visible.value = true
        }
        onNodeWithText("Removing copies…").assertIsDisplayed()
        runOnIdle { result.complete(Outcome.Success(listOf(item.copy(status = OlderVaultCopyStatus.Removed)))) }
        onNodeWithText("Removed", substring = true).performScrollTo().assertIsDisplayed()
        coVerify(exactly = 1) { remove.invoke(review, emptySet()) }
    }

    private fun ComposeUiTest.openRecoveryPrompt(
        upgrade: UpgradePortableVaultRecovery? = null,
        list: ListOlderVaultCopies? = null,
        remove: RemoveOlderVaultCopies? = null,
        visible: () -> Boolean = { true },
    ): SettingsViewModel {
        val access = PortableVaultAccess(
            profileDirectory = "profile",
            pkcs12Path = null,
            certificatePath = null,
            vaultPath = "profile/vault",
            recoveryPassword = "old password",
            recoveryFormat = PortableVaultRecoveryFormat.LegacyBase64Url,
            status = PortableVaultStatus.Ready,
        )
        val presenter = SettingsViewModel(
            changeUserPassword = mockk(),
            getClipboardExpiry = mockk { coEvery { this@mockk.invoke(Unit) } returns ClipboardExpiry.Default },
            setClipboardExpiry = mockk(),
            getThemeMode = mockk { coEvery { this@mockk.invoke(Unit) } returns ThemeMode.System },
            setThemeMode = mockk(),
            getBiometricUnlockState = mockk {
                coEvery { this@mockk.invoke(any()) } returns BiometricUnlockState.Unsupported
            },
            setBiometricUnlock = mockk(),
            getAppVersion = mockk { coEvery { this@mockk.invoke(Unit) } returns "" },
            verifyMasterPassword = mockk { coEvery { this@mockk.invoke("master") } returns true },
            observeSessionLock = mockk { coEvery { this@mockk.invoke(Unit) } returns emptyFlow() },
            getPortableVaultAccess = mockk { coEvery { this@mockk.invoke() } returns Outcome.Success(access) },
            upgradePortableVaultRecovery = upgrade,
            listOlderVaultCopies = list,
            removeOlderVaultCopies = remove,
        )
        setContent {
            if (visible()) SettingsScreen(
                navController = rememberNavController(),
                presenter = presenter,
                snackbarHostState = remember { SnackbarHostState() },
                onThemeModeChanged = {},
            )
        }

        if (list == null) {
            onNodeWithText("Portable Vault Recovery").performClick()
        } else {
            onNodeWithText("Remove older vault copies").performScrollTo().performClick()
        }
        onNodeWithText("Confirm it's you").assertIsDisplayed()
        return presenter
    }
}
