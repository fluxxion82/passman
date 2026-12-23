package ai.passman.domain.keystore

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.model.EncryptedData
import ai.passman.domain.keystore.model.SignedEncryptedFile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.test.runTest

class CombinedFileUseCasesTest {
    @Test
    fun `encrypt and sign forwards the file request and returns the signed result`() = runTest {
        val request = EncryptAndSignFile.Request("/keys", "store", "alias", "password", "salt", "/plain")
        val result = Outcome.Success(SignedEncryptedFile(EncryptedData("/encrypted", "nonce"), "signature"))
        val repository = FakeKeystoreRepository(encryptAndSign = {
            assertEquals(request, it)
            result
        })

        assertEquals(result, EncryptAndSignFile(repository)(request))
    }

    @Test
    fun `decrypt and verify forwards the file request and returns the published path`() = runTest {
        val request = DecryptAndVerifyFile.Request(
            "/keys", "store", "alias", "password", "salt", "/encrypted", "signature",
        )
        val repository = FakeKeystoreRepository(decryptAndVerify = {
            assertEquals(request, it)
            Outcome.Success("/decrypted")
        })

        assertEquals(Outcome.Success("/decrypted"), DecryptAndVerifyFile(repository)(request))
    }
}
