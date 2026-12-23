package ai.passman.viewmodel.pgp.keys

import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class PgpAddSubKeyViewModelTest {
    private val getPgpKey: GetPgpKey = mockk()

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(StandardTestDispatcher())
        coEvery { getPgpKey.invoke(any()) } returns null
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun initialRsaLengths_offerOnly4096And3072() = runTest {
        val vm = PgpAddSubKeyViewModel(42L, getPgpKey, mockk())
        runCurrent()
        assertEquals(listOf("4096", "3072"), vm.lengthOptions.value, "RSA subkeys must start with only 4096 and 3072")
    }

    @Test
    fun onAlgorithmSelected_offersOnly4096And3072ForRsa() = runTest {
        val vm = PgpAddSubKeyViewModel(42L, getPgpKey, mockk())
        val rsa = PgpKeyAlgorithm.entries.filter { it.name.startsWith("RSA") }
        assertTrue(rsa.isNotEmpty(), "The subkey form must offer RSA")
        val options = rsa.associateWith { algorithm ->
            vm.onAlgorithmSelected(PgpKeyAlgorithm.ED25519)
            runCurrent()
            vm.onAlgorithmSelected(algorithm)
            runCurrent()
            vm.lengthOptions.value
        }
        assertEquals(rsa.associateWith { listOf("4096", "3072") }, options, "RSA must offer only 4096 and 3072")
    }
}
