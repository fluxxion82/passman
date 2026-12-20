package ai.passman.domain.pgp

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.test.runTest

class PreferredSigningKeyTest {
    @Test
    fun getPreferredSigningKeyReturnsTheRepositoryValue() = runTest {
        val repository = FakePgpRepository(getPreferredSigningKey = { 42L })

        assertEquals(42L, GetPreferredSigningKey(repository)(Unit))
    }

    @Test
    fun rememberSigningKeyPassesTheIdToTheRepository() = runTest {
        val savedIds = mutableListOf<Long>()
        val repository = FakePgpRepository(setPreferredSigningKey = { savedIds += it })

        RememberSigningKey(repository)(-42L)

        assertEquals(listOf(-42L), savedIds)
    }
}
