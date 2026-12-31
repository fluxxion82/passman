package ai.passman.viewmodel.pgp.keys

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.password.AddPassword
import ai.passman.domain.pgp.CreatePgpKeyPair
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class PgpAddKeyViewModelTest {
    private val createPgpKey: CreatePgpKeyPair = mockk(relaxed = true)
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
    fun generationChoices_excludeDsaAndElGamal() {
        val obsolete = PgpKeyAlgorithm.entries.filter { it.name.startsWith("DSA") || it.name.startsWith("ELGAMAL") }
        assertTrue(obsolete.isEmpty(), "New keys must not offer DSA or ElGamal, found $obsolete")
    }

    @Test
    fun initialRsaLengths_offerOnly4096And3072() = runTest {
        val vm = PgpAddKeyViewModel(createPgpKey, addPassword, mockk())
        runCurrent()
        assertEquals(listOf("4096", "3072"), vm.lengthOptions.value, "New RSA keys must start with only 4096 and 3072")
    }

    @Test
    fun onAlgorithmSelected_offersOnly4096And3072ForRsa() = runTest {
        val vm = PgpAddKeyViewModel(createPgpKey, addPassword, mockk())
        val rsa = PgpKeyAlgorithm.entries.filter { it.name.startsWith("RSA") }
        assertTrue(rsa.isNotEmpty(), "The new key form must offer RSA")
        val options = rsa.associateWith { algorithm ->
            vm.onAlgorithmSelected(PgpKeyAlgorithm.ED25519)
            runCurrent()
            vm.onAlgorithmSelected(algorithm)
            runCurrent()
            vm.lengthOptions.value
        }
        assertEquals(rsa.associateWith { listOf("4096", "3072") }, options, "RSA must offer only 4096 and 3072")
    }

    @Test
    fun onAlgorithmSelected_defaultsNistTo384() = runTest {
        val vm = PgpAddKeyViewModel(createPgpKey, addPassword, mockk())
        assertEquals(PgpKeyAlgorithm.RSA_ENCRYPT, vm.currentAlgorithm.value)

        vm.onAlgorithmSelected(PgpKeyAlgorithm.ECDSA_ECDH)
        runCurrent()

        assertEquals(listOf("384", "521", "256"), vm.lengthOptions.value)
        assertEquals("384", vm.lengthState.value)
    }

    /**
     * RSA-4096 generation takes seconds — the widest double-tap window in the app. The existing
     * isLoading flag flipped inside the coroutine, which leaves a race before it runs; the guard
     * has to trip synchronously on the click.
     */
    @Test
    fun `a second create click while keygen is in flight is ignored`() = runTest {
        coEvery { createPgpKey.invoke(any()) } coAnswers {
            delay(5_000)
            Outcome.Error("boom", PgpFailure.GeneralPgpError("boom"))
        }

        val vm = PgpAddKeyViewModel(createPgpKey = createPgpKey, addPassword = addPassword, copyToClipboard = mockk())
        vm.onCreateSubkeyClick()
        vm.onCreateSubkeyClick()
        runCurrent()

        advanceUntilIdle()
        coVerify(exactly = 1) { createPgpKey.invoke(any()) }
    }
}
