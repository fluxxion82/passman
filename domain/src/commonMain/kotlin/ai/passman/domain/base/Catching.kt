package ai.passman.domain.base

import kotlin.coroutines.cancellation.CancellationException

// Cancellation is how a coroutine unwinds, not a failure: capturing it lets a dead job carry on and
// report a fabricated error. Everything else behaves exactly like runCatching.
inline fun <R> catchingCancellable(block: () -> R): Result<R> =
    try {
        Result.success(block())
    } catch (e: CancellationException) {
        throw e
    } catch (e: Throwable) {
        Result.failure(e)
    }
