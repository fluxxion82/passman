package ai.passman.domain.keystore

import ai.passman.domain.UnconfinedContexts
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

class GetKeystoreTest {

    private val request = GetKeystore.GetKeystoreRequest(path = "/vault", name = "release")

    @Test
    fun `an event raised during the initial load is not dropped`() = runTest {
        val firstRead = CompletableDeferred<Unit>()
        var reads = 0
        var stored = keystore(KeyStoreType.PKCS12)
        val repository = FakeKeystoreRepository(load = { _, _ ->
            if (reads++ == 0) firstRead.await()
            stored
        })
        val events = InMemoryKeystoreEventPersistence(UnconfinedContexts)
        val seen = mutableListOf<KeyStoreInfo?>()
        backgroundScope.launch { GetKeystore(repository, events)(request).toList(seen) }

        runCurrent()
        stored = keystore(KeyStoreType.JKS)
        events.update(KeystoreEvent.Updated)
        firstRead.complete(Unit)
        runCurrent()

        assertEquals(2, seen.size)
        assertEquals(KeyStoreType.JKS, seen.last()?.type)
    }

    private fun keystore(type: KeyStoreType) = KeyStoreInfo(
        path = request.path,
        name = request.name,
        keystorePassword = "pw",
        keyList = emptyList(),
        type = type,
    )
}
