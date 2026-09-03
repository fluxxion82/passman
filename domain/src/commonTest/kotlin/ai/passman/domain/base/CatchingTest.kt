package ai.passman.domain.base

import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame

class CatchingTest {
    @Test
    fun `a successful block returns its value`() {
        assertEquals("ok", catchingCancellable { "ok" }.getOrNull())
    }

    @Test
    fun `an ordinary throwable is captured as a failure`() {
        val boom = IllegalStateException("boom")

        assertSame(boom, catchingCancellable { throw boom }.exceptionOrNull())
    }

    @Test
    fun `a cancellation is rethrown rather than captured`() {
        assertFailsWith<CancellationException> {
            catchingCancellable { throw CancellationException("gone") }
        }
    }

    @Test
    fun `a cancelled coroutine never reaches the failure branch`() = runTest {
        var observed: Result<Unit>? = null
        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            observed = catchingCancellable { delay(1_000) }
        }

        job.cancelAndJoin()

        assertNull(observed)
    }

    @Test
    fun `the block can return from the calling function`() {
        assertEquals("b", firstNonBlank(listOf("", "b")))
    }

    private fun firstNonBlank(values: List<String>): String {
        catchingCancellable { values.forEach { if (it.isNotBlank()) return it } }
        return ""
    }
}
