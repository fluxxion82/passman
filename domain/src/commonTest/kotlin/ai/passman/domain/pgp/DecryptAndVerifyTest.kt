package ai.passman.domain.pgp

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpSignatureStatus
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.test.runTest

class DecryptAndVerifyTest {
    private val signature = PgpSignatureStatus.Verified("ABCD", 42L, "Sender")

    @Test
    fun verifyingTextPassesTheKeyPathAndPasswordToTheMessageApi() = runTest {
        val result = Outcome.Success(PgpDecryption("plain text", signature))
        val repository = FakePgpRepository(verify = { result })

        val decryptAndVerify = DecryptAndVerify(repository)
        val outcome = decryptAndVerify(DecryptAndVerify.DecryptAndVerifyText("cipher", "/key", "password"))

        assertEquals(result, outcome)
        assertEquals(listOf(Triple("cipher", "/key", "password")), repository.verifyCalls)
    }

    @Test
    fun verifyingAFilePassesTheKeyPathAndPasswordToTheFileApi() = runTest {
        val result = Outcome.Success(PgpDecryption("/plain", signature))
        val repository = FakePgpRepository(verifyFile = { result })

        val decryptAndVerify = DecryptAndVerify(repository)
        val outcome = decryptAndVerify(DecryptAndVerify.DecryptAndVerifyFile("/cipher", "/key", "password"))

        assertEquals(result, outcome)
        assertEquals(listOf(Triple("/cipher", "/key", "password")), repository.verifyCalls)
    }
}
