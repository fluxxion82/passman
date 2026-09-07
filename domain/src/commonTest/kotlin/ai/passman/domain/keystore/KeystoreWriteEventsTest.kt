package ai.passman.domain.keystore

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.exception.KeystoreFailure
import ai.passman.domain.keystore.model.KeystoreEvent
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.persistence.KeystoreEventPersistence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.test.runTest

/**
 * The keystore half of the contract [ai.passman.domain.password.PasswordWriteEventsTest] pins for
 * passwords: `GetAllKeystores` and `GetKeystore` reload on a `KeystoreEvent`, so one raised by a
 * failed write re-decrypts the directory to render what is already on screen.
 */
class KeystoreWriteEventsTest {

    private val events = RecordingEvents()

    // ------------------------------------------------------------------ delete keystore

    @Test
    fun `a deleted keystore emits DeletedKeystore and reports true`() = runTest {
        val repository = FakeKeystoreRepository(delete = { _, _, _ -> true })

        val deleted = DeleteKeystore(repository, events).invoke(deleteRequest())

        assertTrue(deleted)
        assertEquals(listOf<KeystoreEvent>(KeystoreEvent.DeletedKeystore("/stores")), events.recorded)
    }

    @Test
    fun `a keystore that could not be deleted emits nothing and reports false`() = runTest {
        val repository = FakeKeystoreRepository(delete = { _, _, _ -> false })

        val deleted = DeleteKeystore(repository, events).invoke(deleteRequest())

        assertFalse(deleted)
        assertEquals(emptyList(), events.recorded, "the keystore is still there, so nothing needs reloading")
    }

    // ------------------------------------------------------------------ delete key

    @Test
    fun `a deleted key emits DeletedKeystoreKey and reports true`() = runTest {
        val repository = FakeKeystoreRepository(deleteKey = { true })

        val deleted = DeleteKeystoreKey(repository, events).invoke(deleteKeyRequest())

        assertTrue(deleted)
        assertEquals(
            listOf<KeystoreEvent>(KeystoreEvent.DeletedKeystoreKey("/stores", "signing")),
            events.recorded,
        )
    }

    @Test
    fun `a key that could not be deleted emits nothing and reports false`() = runTest {
        val repository = FakeKeystoreRepository(deleteKey = { false })

        val deleted = DeleteKeystoreKey(repository, events).invoke(deleteKeyRequest())

        assertFalse(deleted)
        assertEquals(emptyList(), events.recorded)
    }

    // ------------------------------------------------------------------ add key

    @Test
    fun `an added key emits Updated`() = runTest {
        val repository = FakeKeystoreRepository(update = { Outcome.Success(Unit) })

        val outcome = AddKeystoreKey(repository, events).invoke(addKeyRequest())

        assertIs<Outcome.Success<Unit>>(outcome)
        assertEquals(listOf<KeystoreEvent>(KeystoreEvent.Updated), events.recorded)
    }

    @Test
    fun `a key generation that failed emits nothing`() = runTest {
        val repository = FakeKeystoreRepository(
            update = { Outcome.Error("no such algorithm", KeystoreFailure.KeyGenerationFailure) },
        )

        val outcome = AddKeystoreKey(repository, events).invoke(addKeyRequest())

        assertIs<Outcome.Error>(outcome)
        assertEquals(emptyList(), events.recorded, "an unchanged keystore is not an update")
    }

    // ------------------------------------------------------------------ import

    @Test
    fun `an imported keystore emits Created`() = runTest {
        val repository = FakeKeystoreRepository(import = { Outcome.Success(Unit) })

        val outcome = ImportKeystore(repository, events).invoke("/picked/work.pfx")

        assertIs<Outcome.Success<Unit>>(outcome)
        assertEquals(listOf<KeystoreEvent>(KeystoreEvent.Created), events.recorded)
    }

    @Test
    fun `an import that failed emits nothing`() = runTest {
        val repository = FakeKeystoreRepository(
            import = { Outcome.Error("not a keystore", KeystoreFailure.NotFound) },
        )

        val outcome = ImportKeystore(repository, events).invoke("/picked/holiday.jpg")

        assertIs<Outcome.Error>(outcome)
        assertEquals(emptyList(), events.recorded, "no file was installed for a list to pick up")
    }

    // ------------------------------------------------------------------ fixtures

    private fun deleteRequest() = DeleteKeystore.DeleteKeystoreRequest(
        keystorePath = "/stores",
        keystoreName = "work.pfx",
        keystorePassword = "pw",
    )

    private fun deleteKeyRequest() = DeleteKeystoreKey.DeleteKeystoreKeyRequest(
        keystorePath = "/stores",
        keystoreName = "work.pfx",
        keystorePassword = "pw",
        keystoreKeyAlias = "signing",
    )

    private fun addKeyRequest() = AddKeystoreKey.UpdateKeystoreRequest(
        keystorePath = "/stores",
        keystorePassword = "pw",
        keystoreName = "work.pfx",
        newKeyAlias = "signing",
        newKeyPassword = "key-pw",
        newKeyAlgo = KeystoreKeyAlgorithm.RSA,
    )

    private class RecordingEvents : KeystoreEventPersistence {
        val recorded = mutableListOf<KeystoreEvent>()
        override fun events(): SharedFlow<KeystoreEvent> = MutableSharedFlow()
        override suspend fun update(event: KeystoreEvent) {
            recorded += event
        }
    }
}
