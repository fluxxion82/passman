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

    /** Forget a lock the UI never consumed. Called when a new session starts. */
    fun clearPending()
}

/**
 * Replayed, buffered and drop-oldest.
 *
 * **Replay, because a missed lock is worse than a late one.** The lock fires from a timer that does
 * not care what the UI is doing: on Android it can land while the activity is being recreated, and
 * on any platform before the navigation root has subscribed. With a replay-0 flow that event
 * vanishes and the user comes back to a Home screen whose session was destroyed minutes ago — the
 * vault is safe, but the app is lying about where they are. A replayed event navigates them the
 * moment somebody is listening.
 *
 * [clearPending] is the other half: a replayed lock must not throw the user out of the *next*
 * session, so starting one clears it.
 *
 * The bufferless `InMemoryForegroundEventPersistence` next door is the counter-example for the
 * buffer: its `update` suspends until somebody is collecting, which is why its events are silently
 * lost. Two locks queued behind a slow collector are the same lock as far as the user is concerned,
 * so dropping the older one is right.
 */
class InMemorySessionLockPersistence : SessionLockPersistence {
    private val events = MutableSharedFlow<Unit>(
        replay = 1,
        extraBufferCapacity = 1,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )

    override fun events(): Flow<Unit> = events

    override suspend fun update() {
        events.emit(Unit)
    }

    override fun clearPending() = events.resetReplayCache()
}
