package ai.passman.domain.pgp

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.repository.PgpRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlinx.coroutines.test.runTest

class EncryptAndSignPgpTest {
    @Test
    fun textAndFileRequestsKeepBothRolesWhenPathsAreIdentical() = runTest {
        val to = PgpKeyRef("/shared.pgp", "ABCD")
        val from = PgpKeyRef("/shared.pgp", "FEDC")
        val repository = object : PgpRepository by FakePgpRepository() {
            override suspend fun signAndEncrypt(
                plainText: String, recipient: PgpKeyRef, signer: PgpKeyRef, keyPassword: String,
            ): Outcome<String> {
                assertEquals(to, recipient)
                assertEquals(from, signer)
                return Outcome.Success("text")
            }

            override suspend fun signAndEncryptFile(
                plainFilePath: String, recipient: PgpKeyRef, signer: PgpKeyRef, keyPassword: String,
            ): Outcome<String> {
                assertEquals(from, recipient)
                assertEquals(to, signer)
                return Outcome.Success("file")
            }
        }
        val run = EncryptAndSignPgp(repository)
        assertEquals(Outcome.Success("text"), run(EncryptAndSignPgp.EncryptAndSignPgpText("data", to, from, "pw", true)))
        assertEquals(Outcome.Success("file"), run(EncryptAndSignPgp.EncryptAndSignPgpFile("/in", from, to, "pw", true)))
    }

    @Test
    fun referencesRequireBothFieldsAndRedactTheirContents() {
        assertFailsWith<IllegalArgumentException> { PgpKeyRef("/ring", " ") }
        assertFailsWith<IllegalArgumentException> { PgpKeyRef("", "ABCD") }
        assertEquals("PgpKeyRef(redacted)", PgpKeyRef("/ring", "ABCD").toString())
    }
}
