package ai.passman.domain.keystore

import ai.passman.domain.UnconfinedContexts
import ai.passman.domain.base.invoke
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreEvent
import ai.passman.domain.keystore.persistence.InMemoryKeystoreEventPersistence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

class GetAllKeystoresTest {

    @Test
    fun `an event raised during the initial load is not dropped`() = runTest {
        val firstRead = CompletableDeferred<Unit>()
        var reads = 0
        var stored = listOf(keystore("release"))
        val repository = FakeKeystoreRepository(allKeystores = {
            if (reads++ == 0) firstRead.await()
            stored
        })
        val events = InMemoryKeystoreEventPersistence(UnconfinedContexts)
        val seen = mutableListOf<List<KeyStoreInfo>>()
        backgroundScope.launch { GetAllKeystores(repository, events)().toList(seen) }

        runCurrent()
        stored = listOf(keystore("release"), keystore("debug"))
        events.update(KeystoreEvent.Created)
        firstRead.complete(Unit)
        runCurrent()

        assertEquals(2, seen.size)
        assertEquals(listOf("release", "debug"), seen.last().map { it.name })
    }

    private fun keystore(name: String) = KeyStoreInfo(
        path = "/vault/$name",
        name = name,
        keystorePassword = "pw",
        keyList = emptyList(),
        type = KeyStoreType.PKCS12,
    )
}
