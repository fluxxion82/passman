package ai.passman.domain

import ai.passman.domain.base.CoroutinesContextFacade
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.Dispatchers

object UnconfinedContexts : CoroutinesContextFacade {
    override val io: CoroutineContext = Dispatchers.Unconfined
    override val main: CoroutineContext = Dispatchers.Unconfined
    override val default: CoroutineContext = Dispatchers.Unconfined
    override val unconfined: CoroutineContext = Dispatchers.Unconfined
    override val errorHandler: CoroutineContext = Dispatchers.Unconfined
}
