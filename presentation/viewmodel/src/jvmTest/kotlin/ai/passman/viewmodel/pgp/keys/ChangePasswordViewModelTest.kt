package ai.passman.viewmodel.pgp.keys

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.ChangePgpKeyPassword
import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.domain.pgp.model.UserId
import ai.passman.viewvo.navigation.Back
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import io.mockk.slot
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

/**
 * The change re-encrypts every secret key in the ring, so it refuses when the old passphrase does
 * not unlock the primary or — since #116, and unpreflighted — a subkey with a passphrase of its
 * own. Both arrive as `PgpFailure.WrongPassword`; leaving on either reports a change that failed.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ChangePasswordViewModelTest {
    private val getPgpKey: GetPgpKey = mockk(relaxed = true)
    private val changePassword: ChangePgpKeyPassword = mockk(relaxed = true)

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        coEvery { getPgpKey.invoke(42L) } returns keyPair()
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun newVm() = ChangePasswordViewModel(
        keyId = 42L,
        getPgpKey = getPgpKey,
        changePassword = changePassword,
    )

    @Test
    fun `a changed passphrase closes the screen`() = runTest {
        coEvery { changePassword.invoke(any()) } returns Outcome.Success(Unit)
        val vm = newVm()
        runCurrent()

        vm.onOldPasswordChange("correct horse")
        vm.onNewPasswordChange("battery staple")
        vm.onActionClick()

        assertEquals(Back, vm.navigation.tryReceive().getOrNull())
    }

    @Test
    fun `both passphrases and the loaded ring reach the use case`() = runTest {
        coEvery { changePassword.invoke(any()) } returns Outcome.Success(Unit)
        val vm = newVm()
        runCurrent()

        vm.onOldPasswordChange("correct horse")
        vm.onNewPasswordChange("battery staple")
        vm.onActionClick()

        val request = slot<ChangePgpKeyPassword.ChangePgpKeyPasswordRequest>()
        coVerify(exactly = 1) { changePassword.invoke(capture(request)) }
        assertEquals("correct horse", request.captured.oldPassword)
        assertEquals("battery staple", request.captured.newPassword)
        assertEquals(42L, request.captured.keyPair.publicKey.keyId)
    }

    /** A mistyped primary and a subkey the primary's passphrase does not open: both WrongPassword. */
    @Test
    fun `a passphrase that did not unlock the ring leaves the screen open`() = runTest {
        for (message in listOf("the primary key did not unlock", "a subkey did not unlock")) {
            coEvery { changePassword.invoke(any()) } returns Outcome.Error(message, PgpFailure.WrongPassword)
            val vm = newVm()
            runCurrent()

            vm.onOldPasswordChange("typo")
            vm.onActionClick()

            assertNull(vm.navigation.tryReceive().getOrNull(), "closing on: $message")
            assertEquals(
                "That passphrase did not unlock this key — the password was not changed",
                vm.userMessages.tryReceive().getOrNull(),
                "silent on: $message",
            )
        }
    }

    @Test
    fun `a generic failure also leaves the screen open`() = runTest {
        coEvery { changePassword.invoke(any()) } returns
            Outcome.Error("the ring could not be rewritten", PgpFailure.ChangePasswordFailure)
        val vm = newVm()
        runCurrent()

        vm.onActionClick()

        assertNull(vm.navigation.tryReceive().getOrNull())
        assertEquals(
            "Couldn't change the password: the ring could not be rewritten",
            vm.userMessages.tryReceive().getOrNull(),
        )
    }

    @Test
    fun `a change that worked says nothing`() = runTest {
        coEvery { changePassword.invoke(any()) } returns Outcome.Success(Unit)
        val vm = newVm()
        runCurrent()

        vm.onActionClick()

        assertNull(vm.userMessages.tryReceive().getOrNull())
    }

    /** The second call would carry the passphrase the first one just replaced. */
    @Test
    fun `a second tap while the change is running is dropped`() = runTest {
        coEvery { changePassword.invoke(any()) } returns Outcome.Success(Unit)
        val vm = newVm()
        runCurrent()

        vm.onActionClick()
        vm.onActionClick()

        coVerify(exactly = 1) { changePassword.invoke(any()) }
    }

    @Test
    fun `a failed change frees the button to be tried again`() = runTest {
        coEvery { changePassword.invoke(any()) } returns
            Outcome.Error("the primary key did not unlock", PgpFailure.WrongPassword)
        val vm = newVm()
        runCurrent()

        vm.onActionClick()
        assertFalse(vm.isSaving.value)

        vm.onOldPasswordChange("the right one")
        vm.onActionClick()

        coVerify(exactly = 2) { changePassword.invoke(any()) }
    }

    @Test
    fun `an action before the key has loaded never reaches the ring`() = runTest {
        coEvery { getPgpKey.invoke(42L) } returns null
        val vm = newVm()
        runCurrent()

        vm.onActionClick()

        coVerify(exactly = 0) { changePassword.invoke(any()) }
        assertNull(vm.navigation.tryReceive().getOrNull())
        assertFalse(vm.isSaving.value, "the guard wedged the button with no key loaded")
    }

    private fun keyPair(): PgpKeyPair {
        val publicKey = PgpKey(
            fileName = "ada_public_ring.asc",
            path = "/keys/ada_public_ring.asc",
            type = PgpKeyType.Public,
            keyId = 42L,
            creationTime = 0L,
            expirationTime = null,
            isRevoked = false,
            algorithm = "EDDSA",
            bitStrength = 256,
            userIds = listOf(UserId(name = "Ada", email = "ada@example.com", isRevoked = false)),
            fingerprint = "ABCD",
            isMaster = true,
            isSigningKey = true,
            isEncryptionKey = false,
        )
        return PgpKeyPair(publicKey = publicKey, secretKey = publicKey.copy(type = PgpKeyType.Secret))
    }
}
