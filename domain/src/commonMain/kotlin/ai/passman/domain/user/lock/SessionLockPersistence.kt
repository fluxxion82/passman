package ai.passman.domain.user.lock

import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow

/**
 * "The session was locked because nobody was there" — one event, no payload.
 *
 * Deliberately its own channel rather than a reuse of `UserEvent.LoginChanged(Anonymous)`: a manual
 * logout already emits that *and* navigates itself, so a global collector on it would send the user
 * to the login screen twice. This fires only for the automatic lock.
 */
interface SessionLockPersistence {
    fun events(): Flow<Unit>
    suspend fun update()
}

/**
 * Buffered and drop-oldest, so emitting can never suspend the timer.
 *
 * The bufferless `InMemoryForegroundEventPersistence` next door is the counter-example this avoids:
 * its `update` suspends until somebody is collecting, which is why its events are silently lost.
 * Two locks queued behind a slow collector are the same lock as far as the user is concerned, so
 * dropping the older one is right.
 */
class InMemorySessionLockPersistence : SessionLockPersistence {
    private val events = MutableSharedFlow<Unit>(
        extraBufferCapacity = 1,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )

    override fun events(): Flow<Unit> = events

    override suspend fun update() {
        events.emit(Unit)
    }
}
