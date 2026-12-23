package ai.passman.domain.pgp

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.domain.pgp.model.SubKeyAction
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.pgp.model.UserIdAction
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.domain.pgp.repository.PgpRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.test.runTest

/**
 * The PGP half of the contract [ai.passman.domain.password.PasswordWriteEventsTest] pins for
 * passwords. `GetAllPgpKeys` reloads on a `PgpEvent`, so an unconditional emit re-parses every key
 * ring on disk to redraw an unchanged list. A published secret ring changes the list even when
 * writing the corresponding public file failed.
 */
class PgpWriteEventsTest {

    private val events = RecordingEvents()

    // ------------------------------------------------------------------ create

    @Test
    fun `a created key pair emits KeyCreated`() = runTest {
        val repository = FakePgpRepository(keyCreate = { Outcome.Success("Ada-2") })

        val outcome = CreatePgpKeyPair(repository, events).invoke(createRequest())

        assertEquals("Ada-2", assertIs<Outcome.Success<String>>(outcome).value, "return the allocated base name")
        assertEquals(listOf<PgpEvent>(PgpEvent.KeyCreated), events.recorded, "a new pair must refresh the list")
    }

    @Test
    fun `a published secret emits KeyCreated even if the public file failed`() = runTest {
        val failure = Outcome.Error("public file missing", PgpFailure.PublicKeyFileNotWritten)
        val repository = FakePgpRepository(keyCreate = { failure })

        val outcome = CreatePgpKeyPair(repository, events).invoke(createRequest())

        assertEquals<Outcome<String>>(failure, outcome, "the caller must still see the partial failure")
        assertEquals(listOf<PgpEvent>(PgpEvent.KeyCreated), events.recorded, "the secret must appear in the list")
    }

    @Test
    fun `creating a missing public file emits KeyModified only on success`() = runTest {
        val repository = FakePgpRepository(publicKeyFileCreate = { id ->
            if (id == 42L) Outcome.Success(Unit) else Outcome.Error("missing key", PgpFailure.GeneralPgpError("missing key"))
        })
        val create = CreatePublicKeyFile(repository, events)

        assertIs<Outcome.Error>(create(1L), "a refused write must reach the caller")
        assertEquals(emptyList(), events.recorded, "a refused write must not refresh the list")
        assertIs<Outcome.Success<Unit>>(create(42L), "the requested key must be passed to the repository")
        assertEquals(listOf<PgpEvent>(PgpEvent.KeyModified), events.recorded, "the new public file must refresh the key")
    }

    @Test
    fun `a key pair that could not be created emits nothing`() = runTest {
        val repository = FakePgpRepository(
            keyCreate = { Outcome.Error("unsupported curve", PgpFailure.GeneralPgpError("unsupported curve")) },
        )

        val outcome = CreatePgpKeyPair(repository, events).invoke(createRequest())

        assertIs<Outcome.Error>(outcome)
        assertEquals(emptyList(), events.recorded, "nothing was written for a key list to pick up")
    }

    @Test
    fun `deletion refreshes the list only when files changed`() = runTest {
        val refused = Outcome.Error("shared file", PgpFailure.DeleteKeyPairFailure)
        val partial = Outcome.Error("public file remains", PgpFailure.PartialKeyDeletion)
        val repository = object : PgpRepository by FakePgpRepository() {
            override suspend fun deletePgpKey(keyId: Long): Outcome<Unit> = when (keyId) {
                1L -> refused
                2L -> partial
                else -> Outcome.Success(Unit)
            }
        }
        val delete = DeletePgpKey(repository, events)

        assertEquals<Outcome<Unit>>(refused, delete(1L), "the refusal must reach the caller")
        assertEquals(emptyList(), events.recorded, "a refusal must not refresh an unchanged list")
        assertEquals<Outcome<Unit>>(partial, delete(2L), "the caller must see the partial failure")
        assertEquals(listOf<PgpEvent>(PgpEvent.KeyModified), events.recorded, "the list must show the survivor")
        events.recorded.clear()
        assertIs<Outcome.Success<Unit>>(delete(3L), "a complete deletion must report success")
        assertEquals(listOf<PgpEvent>(PgpEvent.KeyModified), events.recorded, "a deleted key must leave the list")
    }

    // ------------------------------------------------------------------ import

    @Test
    fun `an imported ring emits KeyCreated`() = runTest {
        val repository = FakePgpRepository(keyImport = { Outcome.Success(Unit) })

        val outcome = ImportPgpKey(repository, events).invoke("/picked/ring.asc")

        assertIs<Outcome.Success<Unit>>(outcome)
        assertEquals(listOf<PgpEvent>(PgpEvent.KeyCreated), events.recorded)
    }

    @Test
    fun `a refused import emits nothing`() = runTest {
        val repository = FakePgpRepository(keyImport = { Outcome.Error("not a ring", PgpFailure.ImportKeyFailure) })

        val outcome = ImportPgpKey(repository, events).invoke("/picked/holiday.jpg")

        assertIs<Outcome.Error>(outcome)
        assertEquals(emptyList(), events.recorded)
    }

    // ------------------------------------------------------------------ change passphrase

    @Test
    fun `a changed passphrase emits KeyModified`() = runTest {
        val repository = FakePgpRepository(passwordChange = { Outcome.Success(Unit) })

        val outcome = ChangePgpKeyPassword(repository, events).invoke(
            ChangePgpKeyPassword.ChangePgpKeyPasswordRequest("old", "new", keyPair()),
        )

        assertIs<Outcome.Success<Unit>>(outcome)
        assertEquals(listOf<PgpEvent>(PgpEvent.KeyModified), events.recorded)
    }

    /** The commonest failure on this screen, and the one that used to reload the whole key list. */
    @Test
    fun `a wrong passphrase emits nothing`() = runTest {
        val repository = FakePgpRepository(
            passwordChange = { Outcome.Error("the passphrase did not unlock this key", PgpFailure.WrongPassword) },
        )

        val outcome = ChangePgpKeyPassword(repository, events).invoke(
            ChangePgpKeyPassword.ChangePgpKeyPasswordRequest("typo", "new", keyPair()),
        )

        assertIs<Outcome.Error>(outcome)
        assertEquals(emptyList(), events.recorded, "the ring on disk still has the old passphrase")
    }

    // ------------------------------------------------------------------ add subkey

    @Test
    fun `an added subkey emits KeyCreated`() = runTest {
        val repository = FakePgpRepository(subKeyAdd = { Outcome.Success(Unit) })

        val outcome = AddSubKey(repository, events).invoke(addSubKeyRequest())

        assertIs<Outcome.Success<Unit>>(outcome)
        assertEquals(listOf<PgpEvent>(PgpEvent.KeyCreated), events.recorded)
    }

    @Test
    fun `a subkey that could not be added emits nothing`() = runTest {
        val repository = FakePgpRepository(
            subKeyAdd = { Outcome.Error("could not unlock the ring", PgpFailure.AddSubKeyFailure) },
        )

        val outcome = AddSubKey(repository, events).invoke(addSubKeyRequest())

        assertIs<Outcome.Error>(outcome)
        assertEquals(emptyList(), events.recorded)
    }

    // ------------------------------------------------------------------ modify subkey

    @Test
    fun `a revoked subkey emits KeyModified`() = runTest {
        val repository = FakePgpRepository(subKeyModify = { Outcome.Success(Unit) })

        val outcome = ModifySubKey(repository, events).invoke(modifySubKeyRequest())

        assertIs<Outcome.Success<Unit>>(outcome)
        assertEquals(listOf<PgpEvent>(PgpEvent.KeyModified), events.recorded)
    }

    @Test
    fun `a subkey change that did not land emits nothing`() = runTest {
        val repository = FakePgpRepository(
            subKeyModify = { Outcome.Error("could not unlock the ring", PgpFailure.RevokeSubKeyFailure) },
        )

        val outcome = ModifySubKey(repository, events).invoke(modifySubKeyRequest())

        assertIs<Outcome.Error>(outcome)
        assertEquals(emptyList(), events.recorded)
    }

    // ------------------------------------------------------------------ user id

    @Test
    fun `an added user id emits UserIdModification`() = runTest {
        val repository = FakePgpRepository(userIdModify = { Outcome.Success(Unit) })

        val outcome = UpdateUserId(repository, events).invoke(updateUserIdRequest())

        assertIs<Outcome.Success<Unit>>(outcome)
        assertEquals(listOf<PgpEvent>(PgpEvent.UserIdModification), events.recorded)
    }

    @Test
    fun `a user id change that did not land emits nothing`() = runTest {
        val repository = FakePgpRepository(
            userIdModify = { Outcome.Error("could not unlock the ring", PgpFailure.AddUserIdFailure) },
        )

        val outcome = UpdateUserId(repository, events).invoke(updateUserIdRequest())

        assertIs<Outcome.Error>(outcome)
        assertEquals(emptyList(), events.recorded)
    }

    // ------------------------------------------------------------------ fixtures

    private fun createRequest() = CreatePgpKeyPair.CreatePgpKey(
        name = "Ada",
        email = "ada@example.com",
        algorithm = PgpKeyAlgorithm.ED25519,
        length = 256,
        expirationSeconds = 0L,
        password = "pw",
    )

    private fun addSubKeyRequest() = AddSubKey.AddSubKeyRequest(
        keyPair = keyPair(),
        password = "pw",
        algorithm = PgpKeyAlgorithm.ED25519,
        length = 256,
        expirationSeconds = 0L,
    )

    private fun modifySubKeyRequest() = ModifySubKey.ModifySubkeyRequest(
        keyPair = keyPair(),
        password = "pw",
        subKeyId = "99",
        action = SubKeyAction.REVOKE,
    )

    private fun updateUserIdRequest() = UpdateUserId.UpdateUserIdRequest(
        keyPair = keyPair(),
        password = "pw",
        userId = UserId(name = "Ada", email = "ada@example.com", isRevoked = false),
        userIdAction = UserIdAction.ADD,
    )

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
        return PgpKeyPair(
            publicKey = publicKey,
            secretKey = publicKey.copy(type = PgpKeyType.Secret, path = "/keys/ada_secret_ring.asc"),
        )
    }

    private class RecordingEvents : PgpEventPersistence {
        val recorded = mutableListOf<PgpEvent>()
        override fun events(): SharedFlow<PgpEvent> = MutableSharedFlow()
        override suspend fun update(event: PgpEvent) {
            recorded += event
        }
    }
}
