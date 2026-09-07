package ai.passman.viewmodel.passphrase

import ai.passman.viewmodel.passphrase.add.STARTING_STRING_LENGTH
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

/**
 * The regenerate button shared by the add and details screens. Its length comes from a click
 * counter that outlives the edit — the one that carried across Cancel before `resetGeneratedLength`
 * — and the counter is not observable, so every assertion here is on the generated length.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PasswordViewModelTest {

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `the first regenerate on an empty field uses the starting length`() = runTest {
        val vm = TestPasswordViewModel()

        vm.onReGenPass()
        runCurrent()

        assertEquals(STARTING_STRING_LENGTH, vm.password.value.length)
    }

    @Test
    fun `a second regenerate grows the password by one`() = runTest {
        val vm = TestPasswordViewModel()

        vm.onReGenPass()
        runCurrent()
        val first = vm.password.value
        vm.onReGenPass()
        runCurrent()

        assertEquals(STARTING_STRING_LENGTH + 1, vm.password.value.length)
        assertNotEquals(first, vm.password.value, "regenerate must mint a new string, not pad the old one")
    }

    /** The Cancel path: the stored password goes back, and the next regenerate starts from it. */
    @Test
    fun `a reset makes the next regenerate keep the current length`() = runTest {
        val vm = TestPasswordViewModel()

        vm.onReGenPass()
        runCurrent()
        vm.reset()
        vm.onReGenPass()
        runCurrent()

        assertEquals(STARTING_STRING_LENGTH, vm.password.value.length, "the counter survived the reset")
    }

    @Test
    fun `without a reset the next regenerate is one longer`() = runTest {
        val vm = TestPasswordViewModel()

        vm.onReGenPass()
        runCurrent()
        vm.onReGenPass()
        runCurrent()

        assertEquals(STARTING_STRING_LENGTH + 1, vm.password.value.length)
    }

    /** A restored value is the length the next regenerate works from, whatever it is. */
    @Test
    fun `a reset after a restored password regenerates at that password's length`() = runTest {
        val vm = TestPasswordViewModel()

        vm.onReGenPass()
        runCurrent()
        vm.onPasswordChanged("a-stored-password-of-some-length")
        runCurrent()
        vm.reset()
        vm.onReGenPass()
        runCurrent()

        assertEquals("a-stored-password-of-some-length".length, vm.password.value.length)
    }

    @Test
    fun `an edited password is published as typed`() = runTest {
        val vm = TestPasswordViewModel()

        vm.onPasswordChanged("typed by hand")
        runCurrent()

        assertEquals("typed by hand", vm.password.value)
    }

    /** [PasswordViewModel.resetGeneratedLength] is protected for its subclasses; this opens it. */
    private class TestPasswordViewModel : PasswordViewModel() {
        fun reset() = resetGeneratedLength()
    }
}
