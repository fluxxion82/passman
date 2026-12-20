package ai.passman.domain.pgp

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.model.PgpSignatureStatus
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlinx.coroutines.test.runTest

class DecryptPgpTest {
    private val recipient = PgpKeyRef("/path/to/key", "ABCD")

    @Test
    fun decryptingTextPassesTheKeyReferenceAndPasswordThrough() = runTest {
        val result = PgpDecryption("plain text", PgpSignatureStatus.Unchecked(listOf(42L)))
        val repository = FakePgpRepository(decrypt = { Outcome.Success(result) })
        val decryptPgp = DecryptPgp(repository)

        val outcome = decryptPgp(
            DecryptPgp.DecryptPgpData.DecryptPgpText("cipher", recipient, "password"),
        )

        assertIs<Outcome.Success<PgpDecryption>>(outcome)
        assertEquals(result, outcome.value)
        assertEquals(
            listOf(Triple("cipher", recipient, "password")),
            repository.decryptCalls,
        )
    }

    @Test
    fun decryptingAFileRoutesToTheFileApiRatherThanTheMessageApi() = runTest {
        val result = PgpDecryption("/path/to/secret", PgpSignatureStatus.Unsigned)
        val repository = FakePgpRepository(decryptFile = { Outcome.Success(result) })
        val decryptPgp = DecryptPgp(repository)

        val outcome = decryptPgp(
            DecryptPgp.DecryptPgpData.DecryptPgpFile("/path/to/secret.gpg", recipient, "password"),
        )

        assertEquals(result, assertIs<Outcome.Success<PgpDecryption>>(outcome).value)
        assertEquals(
            listOf(Triple("/path/to/secret.gpg", recipient, "password")),
            repository.decryptCalls,
        )
    }

    @Test
    fun wrongPasswordFailuresArePropagatedUnchanged() = runTest {
        val repository = FakePgpRepository(
            decrypt = { Outcome.Error("wrong password", PgpFailure.WrongPassword) },
        )
        val decryptPgp = DecryptPgp(repository)

        val outcome = decryptPgp(
            DecryptPgp.DecryptPgpData.DecryptPgpText("cipher", recipient, "nope"),
        )

        assertIs<Outcome.Error>(outcome)
        assertEquals("wrong password", outcome.message)
        assertIs<PgpFailure.WrongPassword>(outcome.cause)
    }
}
