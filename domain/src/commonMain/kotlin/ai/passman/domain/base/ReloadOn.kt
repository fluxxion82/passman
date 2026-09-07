package ai.passman.domain.base

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.onSubscription

/** [onSubscription] so the first [load] cannot miss an event, [conflate] upstream so a burst costs one. */
internal fun <E, T> SharedFlow<E>.reloading(load: suspend () -> T): Flow<T> = channelFlow {
    onSubscription { send(load()) }
        .conflate()
        .collect { send(load()) }
}
