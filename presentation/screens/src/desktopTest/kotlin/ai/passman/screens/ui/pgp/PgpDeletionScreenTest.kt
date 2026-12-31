package ai.passman.screens.ui.pgp

import ai.passman.design.dialog.ExportPassphraseDialog
import ai.passman.design.pgp.DeleteKeyContent
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.CreatePublicKeyFile
import ai.passman.domain.pgp.DeletePgpKey
import ai.passman.domain.pgp.ExportPgpPrivateKey
import ai.passman.domain.pgp.GetAllPgpKeys
import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpPrivateKeyExport
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.screens.ui.pgp.keys.DeleteKeyScreen
import ai.passman.screens.ui.pgp.keys.PgpKeyDetailsScreen
import ai.passman.viewmodel.pgp.PgpHomeViewModel
import ai.passman.viewmodel.pgp.keys.DeleteKeyViewModel
import ai.passman.viewmodel.pgp.keys.PgpKeyDetailsViewModel
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.RowScope
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.navigation.compose.rememberNavController
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.flowOf

@OptIn(ExperimentalTestApi::class)
class PgpDeletionScreenTest {
    @Test
    fun deleteKeyConfirmation_warnsThatSyncCanRestoreTheFile() = runComposeUiTest {
        setContent {
            DeleteKeyContent(
                isLoading = false,
                isError = false,
                errorMessage = "",
                onConfirmDeleteClick = {},
                onCancelClick = {},
            )
        }

        onNodeWithText("Sync can restore this file from another device.", substring = true)
            .assertExists("the PGP deletion confirmation must explain that sync can restore the file")
            .assertIsDisplayed()
    }

    @Test
    fun deleteKey_pendingDeletionDisablesBothButtons() = runComposeUiTest {
        val delete = mockk<DeletePgpKey>()
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { delete(42L) } coAnswers { result.await() }
        val vm = DeleteKeyViewModel(42L, delete)
        setContent { DeleteKeyScreen(rememberNavController(), vm) }

        onNodeWithText("Delete key").performClick()
        onNodeWithText("Delete key").assertIsNotEnabled()
        onNodeWithText("Cancel").assertIsNotEnabled()
        runOnIdle { result.complete(Outcome.Error("locked", PgpFailure.DeleteKeyPairFailure)) }

        onNodeWithText("locked").assertExists("A failed deletion should explain why the key remains")
        onNodeWithText("Close").assertIsEnabled()
    }

    @Test
    fun deleteSelected_confirmationExplainsLocalDeletionAndSyncRecovery() = runComposeUiTest {
        val named = key(1L, listOf(UserId("Work", "work@example.com", isRevoked = false)))
        val unnamed = key(2L)
        val keys = listOf(named, unnamed, key(3L))
        val vm = openHome(keys)

        fun assertConfirmation(selected: List<PgpKeyPair>, expected: String) {
            runOnIdle {
                vm.exitSelection()
                selected.forEach(vm::toggleSelect)
            }
            onNodeWithContentDescription("Delete selected").performClick()
            onNodeWithText(expected)
                .assertExists("The confirmation must explain deletion from this device and recovery through sync")
                .assertIsDisplayed()
            onNodeWithText("cannot be undone", substring = true, ignoreCase = true).assertDoesNotExist()
            onNodeWithText("Cancel").performClick()
        }

        assertConfirmation(
            listOf(named),
            "Delete \"Work\" from this device? Sync can restore this file from another device.",
        )
        assertConfirmation(
            listOf(unnamed),
            "Delete this PGP key from this device? Sync can restore this file from another device.",
        )
        assertConfirmation(
            keys,
            "Delete 3 PGP keys from this device? Sync can restore these files from another device.",
        )
    }

    @Test
    fun deleteSelected_disablesTheActionUntilTheBatchFinishes() = runComposeUiTest {
        val first = key(1L)
        val second = key(2L)
        val delete = mockk<DeletePgpKey>()
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { delete(1L) } coAnswers { result.await() }
        val vm = openHome(listOf(first, second), delete)

        runOnIdle { vm.toggleSelect(first) }
        onNodeWithContentDescription("Delete selected").performClick()
        onNodeWithText("Delete").performClick()
        onNodeWithContentDescription("Delete selected").assertIsNotEnabled()
        runOnIdle {
            vm.toggleSelect(second)
            result.complete(Outcome.Success(Unit))
        }
        onNodeWithContentDescription("Delete selected").assertIsEnabled()
        assertEquals(setOf(2L), vm.selectedIds.value, "The new selection must remain ready for a separate deletion")
    }

    @Test
    fun keyDetails_unavailableKeyShowsLoadMessageInsteadOfActions() = runComposeUiTest {
        val events = openDetails(key(42L), null)
        onNodeWithText("Export private key…").assertExists("The original key must offer export")

        runOnIdle { events.tryEmit(PgpEvent.KeyModified) }

        onNodeWithText("This key could not be loaded")
            .assertExists("The details screen must explain that the key could not be loaded")
            .assertIsDisplayed()
        onNodeWithText("Export private key…").assertDoesNotExist()
        onNodeWithText("Share public key").assertDoesNotExist()
        onNodeWithText("Password").assertDoesNotExist()
        onNodeWithText("User Ids").assertDoesNotExist()
    }

    @Test
    fun userIds_reorderingClearsSelection() = runComposeUiTest {
        val users = listOf(
            UserId("Ada", "ada@example.com", isRevoked = false),
            UserId("Bea", "bea@example.com", isRevoked = false),
        )
        val events = openDetails(key(42L, users), key(42L, users.reversed()))
        onNodeWithText("User Ids").performClick()
        onNodeWithText("Ada").performClick()
        onNodeWithContentDescription("Remove user id").assertExists("Selecting an identity must offer removal")

        runOnIdle { events.tryEmit(PgpEvent.UserIdModification) }

        onNodeWithText("Add user ID", useUnmergedTree = true)
            .assertExists("A reordered list must require a new selection")
        onNodeWithContentDescription("Remove user id").assertDoesNotExist()
        onNodeWithContentDescription("Revoke user id").assertDoesNotExist()
    }

    @Test
    fun subKeys_omitBitStrengthOnlyForMlKem() = runComposeUiTest {
        val hybrid = key(7L).publicKey
        every { hybrid.algorithm } returns "ML-KEM-768+X25519"
        every { hybrid.bitStrength } returns 192
        val classical = key(8L).publicKey
        every { classical.algorithm } returns "ECDH"
        every { classical.bitStrength } returns 192
        openDetails(key(42L, subKeys = listOf(hybrid, classical)), null)

        onNodeWithText("Sub Keys").performClick()
        onNodeWithText("ML-KEM-768+X25519", useUnmergedTree = true).assertIsDisplayed()
        onNodeWithText("ML-KEM-768+X25519 · 192 bit", useUnmergedTree = true).assertDoesNotExist()
        onNodeWithText("ECDH · 192 bit", useUnmergedTree = true).assertIsDisplayed()
    }

    @Test
    fun subKeys_shorteningClearsSelection() = runComposeUiTest {
        val subKeys = listOf(key(7L).publicKey, key(8L).publicKey)
        val events = openDetails(key(42L, subKeys = subKeys), key(42L, subKeys = subKeys.drop(1)))
        onNodeWithText("Sub Keys").performClick()
        onNodeWithText("00000007").performClick()
        onNodeWithText("Remove").assertExists("Selecting a subkey must offer removal")

        runOnIdle { events.tryEmit(PgpEvent.KeyModified) }

        onNodeWithText("Add subkey", useUnmergedTree = true)
            .assertExists("The remaining subkey must not inherit the removed row's selection")
        onNodeWithText("Remove").assertDoesNotExist()
        onNodeWithText("Revoke").assertDoesNotExist()
    }

    @Test
    fun createPublicKeyFile_disablesButtonWhileWriting() = runComposeUiTest {
        val create = mockk<CreatePublicKeyFile>()
        val result = CompletableDeferred<Outcome<Unit>>()
        coEvery { create(42L) } coAnswers { result.await() }
        val original = key(42L)
        every { original.hasPublicKeyFile } returns false
        openDetails(original, original, create)

        onNodeWithText("Create public key file").performClick()
        onNodeWithText("Create public key file").assertIsNotEnabled()
        runOnIdle { result.complete(Outcome.Error("Disk full", PgpFailure.GeneralPgpError("Disk full"))) }
        onNodeWithText("Create public key file")
            .assertExists("A failed write must leave the creation button available for retry")
            .assertIsEnabled()
    }

    @Test
    fun privateExportPrompt_explainsThatSubkeysKeepTheirOwnPassphrases() = runComposeUiTest {
        setContent { ExportPassphraseDialog("Alice", {}, {}) }
        onNodeWithText(
            "Enter the passphrase for \"Alice\" to export its secret key ring. " +
                "The exported file keeps the protection it has now. " +
                "If a subkey has a passphrase of its own, keep that one too.",
        ).assertIsDisplayed()
    }

    @Test
    fun privateExportConfirmation_warnsAboutUnreadableFilesWithoutBlockingExport() = runComposeUiTest {
        val export = mockk<ExportPgpPrivateKey>(relaxed = true)
        coEvery { export(any()) } returns Outcome.Success(
            PgpPrivateKeyExport("/secret-keys/private-key-000000000000002A.asc", listOf("damaged.asc", "partial.gpg")),
        )
        openDetails(key(42L), null, export = export)

        onNodeWithText("private-key-000000000000002A.asc", substring = true).assertIsDisplayed()
        onNodeWithText(
            "Fingerprint: FP42\n" +
                "damaged.asc could not be fully checked. This export may lack newer subkeys.\n" +
                "partial.gpg could not be fully checked. This export may lack newer subkeys.",
        ).assertIsDisplayed()
        onNodeWithText("Export").assertIsEnabled()
    }

    private fun ComposeUiTest.openHome(
        keys: List<PgpKeyPair>,
        delete: DeletePgpKey = mockk(),
    ): PgpHomeViewModel {
        val getAll = mockk<GetAllPgpKeys>()
        coEvery { getAll(Unit) } returns flowOf(keys)
        val vm = PgpHomeViewModel(getAll, mockk(), mockk(), mockk(), delete, mockk())
        val actions = mutableStateOf<@Composable RowScope.() -> Unit>({})
        val bar = mutableStateOf<(@Composable () -> Unit)?>(null)
        val host = SnackbarHostState()
        setContent {
            Column {
                bar.value?.invoke()
                PgpHomeScreen(rememberNavController(), vm, actions, bar, host)
            }
        }
        return vm
    }

    private fun ComposeUiTest.openDetails(
        original: PgpKeyPair,
        refreshed: PgpKeyPair?,
        create: CreatePublicKeyFile = mockk(),
        export: ExportPgpPrivateKey? = null,
    ): MutableSharedFlow<PgpEvent> {
        val getKey = mockk<GetPgpKey>()
        coEvery { getKey(42L) } returns original andThen refreshed
        val events = MutableSharedFlow<PgpEvent>(extraBufferCapacity = 1)
        val persistence = mockk<PgpEventPersistence>()
        every { persistence.events() } returns events
        val vm = PgpKeyDetailsViewModel(42L, getKey, mockk(), create, export ?: mockk(), mockk(), persistence)
        val host = SnackbarHostState()
        setContent { PgpKeyDetailsScreen(rememberNavController(), vm, host) }
        if (export != null) runOnIdle { vm.onExportPassphraseEntered("password") }
        return events
    }

    private fun key(
        id: Long,
        userIds: List<UserId> = emptyList(),
        subKeys: List<PgpKey> = emptyList(),
    ): PgpKeyPair {
        val key = mockk<PgpKeyPair>(relaxed = true)
        every { key.publicKey.keyId } returns id
        every { key.publicKey.fingerprint } returns "FP$id"
        every { key.publicKey.userIds } returns userIds
        every { key.publicKey.subKeys } returns subKeys
        every { key.secretKey } returns mockk(relaxed = true)
        return key
    }
}
