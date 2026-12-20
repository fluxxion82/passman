package ai.passman.domain.pgp

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.test.runTest

class PreferredSigningKeyTest {
    @Test
    fun getPreferredSigningKeyReturnsTheRepositoryValue() = runTest {
        val fingerprint = "A".repeat(24) + "000000000000002A"
        val repository = FakePgpRepository(getPreferredSigningKey = { fingerprint })

        assertEquals(fingerprint, GetPreferredSigningKey(repository)(Unit))
    }

    @Test
    fun rememberSigningKeyPassesTheIdToTheRepository() = runTest {
        val fingerprint = "B".repeat(24) + "FFFFFFFFFFFFFFD6"
        val savedFingerprints = mutableListOf<String>()
        val repository = FakePgpRepository(setPreferredSigningKey = { savedFingerprints += it })

        RememberSigningKey(repository)(fingerprint)

        assertEquals(listOf(fingerprint), savedFingerprints)
    }
}
