package ai.passman.domain.keystore

import ai.passman.domain.UnconfinedContexts
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreEvent
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.keystore.persistence.InMemoryKeystoreEventPersistence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

class GetKeystoreTest {

    private val request = GetKeystore.GetKeystoreRequest(path = "/vault", name = "release")

    @Test
    fun `an event raised during the initial load is not dropped`() = runTest {
        val firstRead = CompletableDeferred<Unit>()
        var reads = 0
        var stored: KeystoreLookup = found(KeyStoreType.PKCS12)
        val repository = FakeKeystoreRepository(load = { _, _ ->
            if (reads++ == 0) firstRead.await()
            stored
        })
        val events = InMemoryKeystoreEventPersistence(UnconfinedContexts)
        val seen = mutableListOf<KeystoreLookup>()
        backgroundScope.launch { GetKeystore(repository, events)(request).toList(seen) }

        runCurrent()
        stored = found(KeyStoreType.JKS)
        events.update(KeystoreEvent.Updated)
        firstRead.complete(Unit)
        runCurrent()

        assertEquals(2, seen.size)
        assertEquals(KeyStoreType.JKS, assertIs<KeystoreLookup.Found>(seen.last()).keystore.type)
    }

    @Test
    fun `a keystore the directory no longer lists is reported absent`() = runTest {
        var stored: KeystoreLookup = found(KeyStoreType.PKCS12)
        val repository = FakeKeystoreRepository(load = { _, _ -> stored })
        val events = InMemoryKeystoreEventPersistence(UnconfinedContexts)
        val seen = mutableListOf<KeystoreLookup>()
        backgroundScope.launch { GetKeystore(repository, events)(request).toList(seen) }

        runCurrent()
        stored = KeystoreLookup.Absent
        events.update(KeystoreEvent.DeletedKeystore(request.path))
        runCurrent()

        assertEquals(2, seen.size)
        assertEquals(KeystoreLookup.Absent, seen.last())
    }

    /** Absence and an unreadable directory have to stay apart: only the first means "deleted". */
    @Test
    fun `a directory that will not list is reported unavailable rather than absent`() = runTest {
        var stored: KeystoreLookup = found(KeyStoreType.PKCS12)
        val repository = FakeKeystoreRepository(load = { _, _ -> stored })
        val events = InMemoryKeystoreEventPersistence(UnconfinedContexts)
        val seen = mutableListOf<KeystoreLookup>()
        backgroundScope.launch { GetKeystore(repository, events)(request).toList(seen) }

        runCurrent()
        stored = KeystoreLookup.Unavailable
        events.update(KeystoreEvent.Updated)
        runCurrent()

        assertEquals(2, seen.size)
        assertEquals(KeystoreLookup.Unavailable, seen.last())
    }

    private fun found(type: KeyStoreType) = KeystoreLookup.Found(
        KeyStoreInfo(
            path = request.path,
            name = request.name,
            keystorePassword = "pw",
            keyList = emptyList(),
            type = type,
        )
    )
}
