package ai.passman.viewmodel.keystore.details

import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.DeleteKeystore
import ai.passman.domain.keystore.DeleteKeystoreKey
import ai.passman.domain.keystore.GetKeystore
import ai.passman.domain.keystore.GetKeystoreAliases
import ai.passman.domain.keystore.exception.KeystoreFailure
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.keystore.persistence.InMemoryKeystoreEventPersistence
import ai.passman.domain.keystore.repository.KeystoreRepository
import ai.passman.domain.settings.ShareFile
import ai.passman.domain.settings.model.ShareFileKind
import ai.passman.domain.user.lock.EndLostSession
import ai.passman.viewvo.navigation.Back
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlin.coroutines.CoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

/** Pins that the keystore file never leaves the app without a confirmed, correctly-named request. */
@OptIn(ExperimentalCoroutinesApi::class)
class KeystoreDetailsViewModelTest {
    private val getKeystore: GetKeystore = mockk(relaxed = true)
    private val getKeystoreAliases: GetKeystoreAliases = mockk(relaxed = true)
    private val deleteKeystore: DeleteKeystore = mockk(relaxed = true)
    private val deleteKeystoreKey: DeleteKeystoreKey = mockk(relaxed = true)
    private val shareFile: ShareFile = mockk(relaxed = true)
    private val endLostSession: EndLostSession = mockk(relaxed = true)

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun newVm() = KeystoreDetailsViewModel(
        keystorePath = "/stores",
        keystoreName = "default.pfx",
        getKeystore = getKeystore,
        getKeystoreAliases = getKeystoreAliases,
        endLostSession = endLostSession,
        deleteKeystore = deleteKeystore,
        deleteKeystoreKey = deleteKeystoreKey,
        shareFile = shareFile,
    )

    @Test
    fun missingSessionOnUnlockClearsPassword() = runTest {
        coEvery { getKeystore.invoke(any()) } returns flowOf(KeystoreLookup.Found(info, KeystoreFailure.NoSession))
        coEvery { getKeystoreAliases.invoke(any()) } returns Outcome.Error("Sign in again.", KeystoreFailure.NoSession)
        val vm = newVm()
        vm.onPasswordChanged("correct")

        vm.onPasswordEntered()

        coVerify(exactly = 1) {
            getKeystoreAliases.invoke(GetKeystoreAliases.AliasListRequest(info.path, info.name, "correct"))
        }
        coVerify(exactly = 1) { endLostSession.invoke(Unit) }
        assertEquals("", vm.keyStorePassword.value)
        assertFalse(vm.isError.value)
    }

    @Test
    fun missingSessionAfterKeyDeletionClearsPassword() = runTest {
        coEvery { deleteKeystoreKey.invoke(any()) } returns true
        coEvery { getKeystoreAliases.invoke(any()) } returns Outcome.Error("Sign in again.", KeystoreFailure.NoSession)
        val vm = newVm()
        vm.onPasswordChanged("correct")

        vm.onDeleteKeyClick(KeystoreKey("signing", "", KeystoreKeyAlgorithm.RSA))

        coVerify(exactly = 1) { endLostSession.invoke(Unit) }
        assertEquals("", vm.keyStorePassword.value)
        assertFalse(vm.isError.value)
    }

    @Test
    fun wrongPasswordShowsLoadErrorWithoutLocking() = runTest {
        coEvery { getKeystore.invoke(any()) } returns flowOf(KeystoreLookup.Found(info))
        coEvery { getKeystoreAliases.invoke(any()) } returns
            Outcome.Error("Wrong password.", KeystoreFailure.GetAliasesFailure)
        val vm = newVm()
        vm.onPasswordChanged("wrong")

        vm.onPasswordEntered()

        assertTrue(vm.isError.value)
        coVerify(exactly = 0) { endLostSession.invoke(Unit) }
    }

    @Test
    fun `share click stages the keystore file and only a confirmation releases it`() = runTest {
        val vm = newVm()

        vm.onShareKeystoreClick()

        val staged = assertNotNull(vm.pendingShare.value)
        assertEquals("/stores/default.pfx", staged.filePath)
        assertEquals("default.pfx", staged.displayName)
        assertEquals(ShareFileKind.EntireKeystore, staged.kind)
        coVerify(exactly = 0) { shareFile.invoke(any()) }

        vm.onShareConfirmed()

        coVerify(exactly = 1) { shareFile.invoke(staged) }
        assertNull(vm.pendingShare.value)
    }

    /** The screen renders the password prompt on a null keystoreInfo, so absence must navigate. */
    @Test
    fun `a keystore deleted under the screen navigates back rather than re-prompting`() = runTest {
        coEvery { getKeystore.invoke(any()) } returns flowOf(KeystoreLookup.Found(info), KeystoreLookup.Absent)
        coEvery { getKeystoreAliases.invoke(any()) } returns Outcome.Success(emptyList())
        val vm = newVm()

        vm.onPasswordEntered()

        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
        assertEquals(info, vm.keystoreInfo.value)
    }

    /**
     * A directory that will not list reads exactly like a deleted keystore, and the screen is a
     * legitimate one to be on — so it gets the error state, not a pop.
     */
    @Test
    fun `a keystore directory that cannot be read shows an error and stays put`() = runTest {
        coEvery { getKeystore.invoke(any()) } returns
            flowOf(KeystoreLookup.Found(info), KeystoreLookup.Unavailable)
        coEvery { getKeystoreAliases.invoke(any()) } returns Outcome.Success(emptyList())
        val vm = newVm()

        vm.onPasswordEntered()

        assertNull(vm.navigation.tryReceive().getOrNull())
        assertTrue(vm.isError.value)
        assertEquals(info, vm.keystoreInfo.value)
    }

    /**
     * Deleting from this screen navigates back once. The delete raises the KeystoreEvent that
     * GetKeystore reloads on, so the real use cases hand the view model a second reason to leave;
     * the screen pops per event, and a second pop lands past KeystoreHome. The mocked-use-case
     * tests above cannot see that, which is why this one wires the real ones.
     */
    @Test
    fun `deleting the keystore from this screen navigates back exactly once`() = runTest {
        val repository: KeystoreRepository = mockk()
        var present = true
        coEvery { repository.loadKeystore(any(), any()) } answers {
            if (present) KeystoreLookup.Found(info) else KeystoreLookup.Absent
        }
        coEvery { repository.deleteKeystore(any(), any(), any()) } answers {
            present = false
            true
        }
        coEvery { getKeystoreAliases.invoke(any()) } returns Outcome.Success(emptyList())
        val events = InMemoryKeystoreEventPersistence(UnconfinedContexts)
        val vm = KeystoreDetailsViewModel(
            keystorePath = "/stores",
            keystoreName = "default.pfx",
            getKeystore = GetKeystore(repository, events),
            getKeystoreAliases = getKeystoreAliases,
            endLostSession = endLostSession,
            deleteKeystore = DeleteKeystore(repository, events),
            deleteKeystoreKey = deleteKeystoreKey,
            shareFile = shareFile,
        )

        vm.onPasswordEntered()
        vm.onDeleteKeystoreClicked()

        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
        assertNull(vm.navigation.tryReceive().getOrNull())
    }

    @Test
    fun `dismissing the confirmation shares nothing`() = runTest {
        val vm = newVm()
        vm.onShareKeystoreClick()

        vm.onShareDismissed()

        assertNull(vm.pendingShare.value)
        coVerify(exactly = 0) { shareFile.invoke(any()) }
    }

    private val info = KeyStoreInfo(
        path = "/stores",
        name = "default.pfx",
        keystorePassword = "pw",
        keyList = emptyList(),
        type = KeyStoreType.PKCS12,
    )

    private object UnconfinedContexts : CoroutinesContextFacade {
        override val io: CoroutineContext = Dispatchers.Unconfined
        override val main: CoroutineContext = Dispatchers.Unconfined
        override val default: CoroutineContext = Dispatchers.Unconfined
        override val unconfined: CoroutineContext = Dispatchers.Unconfined
        override val errorHandler: CoroutineContext = Dispatchers.Unconfined
    }
}
