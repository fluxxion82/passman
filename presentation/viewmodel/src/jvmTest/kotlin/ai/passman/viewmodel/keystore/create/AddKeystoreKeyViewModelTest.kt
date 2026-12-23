package ai.passman.viewmodel.keystore.create

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.AddKeystoreKey
import ai.passman.domain.keystore.GetKeystore
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.password.AddPassword
import ai.passman.domain.user.exception.AuthFailure
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.ErrorCreation
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class AddKeystoreKeyViewModelTest {
    private val getKeystore: GetKeystore = mockk(relaxed = true)
    private val addKeystoreKey: AddKeystoreKey = mockk(relaxed = true)
    private val addPassword: AddPassword = mockk(relaxed = true)

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(StandardTestDispatcher())
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `a keystore deleted under the screen navigates back`() = runTest {
        coEvery { getKeystore.invoke(any()) } returns flowOf(KeystoreLookup.Absent)

        val vm = newVm()
        runCurrent()

        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
    }

    /** An unreadable directory is not a deleted keystore, so it says so instead of popping. */
    @Test
    fun `a keystore directory that cannot be read reports the error instead of navigating`() = runTest {
        coEvery { getKeystore.invoke(any()) } returns flowOf(KeystoreLookup.Unavailable)

        val vm = newVm()
        runCurrent()

        assertEquals(
            ErrorCreation("the keystore could not be read"),
            vm.navigation.tryReceive().getOrNull(),
        )
    }

    @Test
    fun `a failed add reports only the error and skips saving the password`() = runTest {
        val store = KeyStoreInfo("/tmp/store.pfx", "store", "", emptyList(), KeyStoreType.PKCS12)
        coEvery { getKeystore.invoke(any()) } returns flowOf(KeystoreLookup.Found(store))
        val error = Outcome.Error("Alias already exists", AuthFailure.KeystoreCreationFailure)
        coEvery { addKeystoreKey.invoke(any()) } returns error
        val vm = newVm()
        vm.onKeyAliasChanged("existing")
        vm.onKeyPasswordChanged("key-password")
        vm.onKeystorePasswordChanged("store-password")
        vm.onSavePasswordClicked(true)
        runCurrent()
        assertTrue(vm.isSavePassToListChecked.value)

        vm.onAddKeyClick()
        runCurrent()

        assertEquals(ErrorCreation(error.message), vm.navigation.tryReceive().getOrNull())
        advanceUntilIdle()
        assertTrue(vm.navigation.tryReceive().isFailure)
        coVerify(exactly = 0) { addPassword.invoke(any()) }
        assertFalse(vm.isLoading.value)
    }

    private fun newVm() = AddKeystoreKeyViewModel(
        keystorePath = "/tmp/store.pfx",
        keystoreName = "store",
        getKeystore = getKeystore,
        addKeystoreKey = addKeystoreKey,
        addPassword = addPassword,
    )

    /** Adding a key runs a slow keygen; a double-tap must not mint two keys. */
    @Test
    fun `a second add click while one is in flight is ignored`() = runTest {
        coEvery { addKeystoreKey.invoke(any()) } coAnswers {
            delay(5_000)
            Outcome.Error("boom", AuthFailure.KeystoreCreationFailure)
        }

        val vm = AddKeystoreKeyViewModel(
            keystorePath = "/tmp/store.pfx",
            keystoreName = "store",
            getKeystore = getKeystore,
            addKeystoreKey = addKeystoreKey,
            addPassword = addPassword,
        )
        runCurrent()
        vm.onAddKeyClick()
        runCurrent()
        vm.onAddKeyClick()
        runCurrent()

        advanceUntilIdle()
        coVerify(exactly = 1) { addKeystoreKey.invoke(any()) }
    }
}
