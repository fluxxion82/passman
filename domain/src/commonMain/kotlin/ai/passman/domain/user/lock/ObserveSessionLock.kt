package ai.passman.domain.user.lock

import ai.passman.domain.base.Usecase
import kotlinx.coroutines.flow.Flow

/** Emits once each time the idle timer locked the vault, for whoever owns navigation. */
class ObserveSessionLock(
    private val sessionLockPersistence: SessionLockPersistence,
) : Usecase<Unit, Flow<Unit>> {
    override suspend fun invoke(param: Unit): Flow<Unit> = sessionLockPersistence.events()
}
