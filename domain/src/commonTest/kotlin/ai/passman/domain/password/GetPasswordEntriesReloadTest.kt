package ai.passman.domain.password

import ai.passman.domain.UnconfinedContexts
import ai.passman.domain.base.invoke
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.password.model.PasswordEvent
import ai.passman.domain.password.persistence.InMemoryPasswordEventPersistence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

class GetPasswordEntriesReloadTest {

    @Test
    fun `an event raised during the initial load is not dropped`() = runTest {
        val firstRead = CompletableDeferred<Unit>()
        var reads = 0
        var stored = listOf(entry("gmail"))
        val repository = FakePasswordRepository(entries = {
            if (reads++ == 0) firstRead.await()
            stored
        })
        val events = InMemoryPasswordEventPersistence(UnconfinedContexts)
        val seen = mutableListOf<List<PasswordEntry>>()
        backgroundScope.launch { GetPasswordEntries(repository, events)().toList(seen) }

        runCurrent()
        stored = listOf(entry("gmail"), entry("coinbase"))
        events.update(PasswordEvent.Updated)
        firstRead.complete(Unit)
        runCurrent()

        assertEquals(2, seen.size)
        assertEquals(listOf("coinbase", "gmail"), seen.last().map { it.entryName })
    }

    @Test
    fun `a burst of events does not cost a reload each`() = runTest {
        val firstRead = CompletableDeferred<Unit>()
        var reads = 0
        val repository = FakePasswordRepository(entries = {
            if (reads++ == 0) firstRead.await()
            emptyList()
        })
        val events = InMemoryPasswordEventPersistence(UnconfinedContexts)
        backgroundScope.launch { GetPasswordEntries(repository, events)().collect() }

        runCurrent()
        repeat(20) { events.update(PasswordEvent.Updated) }
        firstRead.complete(Unit)
        runCurrent()

        assertTrue(reads in 2..3, "20 events cost $reads vault reads")
    }

    private fun entry(name: String) = PasswordEntry(
        id = "1",
        entryName = name,
        username = "joe",
        password = "pw",
        website = "",
        notes = "",
        dateCreated = 42314L,
        uuid = name,
    )
}
