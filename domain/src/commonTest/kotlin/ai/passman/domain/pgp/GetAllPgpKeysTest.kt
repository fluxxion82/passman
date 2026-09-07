package ai.passman.domain.pgp

import ai.passman.domain.UnconfinedContexts
import ai.passman.domain.base.invoke
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.domain.pgp.persistence.InMemoryPgpEventPersistence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

class GetAllPgpKeysTest {

    @Test
    fun `an event raised during the initial load is not dropped`() = runTest {
        val firstRead = CompletableDeferred<Unit>()
        var reads = 0
        var stored = listOf(keyPair(1L))
        val repository = FakePgpRepository(keys = {
            if (reads++ == 0) firstRead.await()
            stored
        })
        val events = InMemoryPgpEventPersistence(UnconfinedContexts)
        val seen = mutableListOf<List<PgpKeyPair>>()
        backgroundScope.launch { GetAllPgpKeys(repository, events)().toList(seen) }

        runCurrent()
        stored = listOf(keyPair(1L), keyPair(2L))
        events.update(PgpEvent.KeyCreated)
        firstRead.complete(Unit)
        runCurrent()

        assertEquals(2, seen.size)
        assertEquals(listOf(1L, 2L), seen.last().map { it.publicKey.keyId })
    }

    private fun keyPair(keyId: Long) = PgpKeyPair(
        publicKey = PgpKey(
            fileName = "$keyId.asc",
            path = "/pgp/$keyId.asc",
            type = PgpKeyType.Public,
            keyId = keyId,
            creationTime = 0L,
            expirationTime = null,
            isRevoked = false,
            algorithm = "RSA",
            bitStrength = 4096,
            userIds = emptyList(),
            fingerprint = "$keyId",
            isMaster = true,
            isSigningKey = true,
            isEncryptionKey = false,
        ),
        secretKey = null,
    )
}
