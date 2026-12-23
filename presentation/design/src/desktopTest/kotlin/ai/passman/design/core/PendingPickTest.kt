package ai.passman.design.core

import androidx.compose.runtime.mutableStateOf
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame

class PendingPickTest {

    private val state = mutableStateOf<String?>(null)
    private val pending = PendingPick(state)
    private val requests = Requests()
    private var launches = 0

    @Test
    fun aSecondTapKeepsTheFirstPickerRequestCurrent() {
        pending.open(requests::begin) { launches++ }
        pending.open(requests::begin) { launches++ }

        val result = pending.take()
        assertEquals("first", result, "the first picker result was tagged with the second request's id")
        assertEquals(result, requests.current)
        assertEquals(1, requests.allocated)
        assertEquals(1, launches)
        assertNull(pending.take())
    }

    @Test
    fun anotherPickerCanOpenWhileTheFirstResultIsStaging() {
        pending.open(requests::begin) { launches++ }
        val staging = pending.take()

        pending.open(requests::begin) { launches++ }

        assertEquals(2, launches)
        assertEquals("first", staging)
        assertEquals("second", pending.take())
        assertEquals("second", requests.current)
    }

    @Test
    fun cancellingThePickerAllowsAnotherRequest() {
        pending.open(requests::begin) { launches++ }
        pending.take()

        pending.open(requests::begin) { launches++ }

        assertEquals(2, launches)
        assertEquals("second", pending.take())
    }

    @Test
    fun aSecondTapAfterRecreationKeepsTheSavedRequestCurrent() {
        pending.open(requests::begin) { launches++ }
        val restored = PendingPick(mutableStateOf(state.value))

        restored.open(requests::begin) { launches++ }

        val result = restored.take()
        assertEquals("first", result, "the second tap replaced the restored picker's request id")
        assertEquals(result, requests.current)
        assertEquals(1, requests.allocated)
        assertEquals(1, launches)
        assertNull(restored.take())
    }

    @Test
    fun aResultDeliveredDuringLaunchGetsItsIdAndFreesThePicker() {
        pending.open(requests::begin) {
            launches++
            assertEquals("first", pending.take())
        }
        assertNull(state.value)

        pending.open(requests::begin) { launches++ }

        assertEquals(2, launches)
        assertEquals("second", pending.take())
    }

    @Test
    fun aLaunchFailurePropagatesAndAllowsAnotherRequest() {
        val failure = IllegalStateException("picker unavailable")
        val thrown = assertFailsWith<IllegalStateException> {
            pending.open(requests::begin) { throw failure }
        }
        assertSame(failure, thrown)

        pending.open(requests::begin) { launches++ }

        assertEquals(1, launches)
        assertEquals("second", pending.take())
    }

    private class Requests {
        private val ids = listOf("first", "second")
        var allocated = 0
            private set
        var current: String? = null
            private set

        fun begin(): String = ids[allocated++].also { current = it }
    }
}
