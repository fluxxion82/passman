package ai.passman.viewmodel.lock

import ai.passman.domain.base.invoke
import ai.passman.domain.settings.ObserveVaultCopyRemovalInterruptions
import ai.passman.domain.user.lock.ObserveSessionLock
import ai.passman.domain.user.lock.RecordUserActivity
import ai.passman.viewmodel.base.BaseViewModel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow

/**
 * The UI's half of the idle lock: it reports that somebody is there, and it hears when the vault
 * decided nobody was.
 *
 * Owned by the navigation root rather than by a screen, because the lock has to be observed from
 * wherever the user happens to be — a ViewModel scoped to one screen would stop listening the
 * moment they navigated away from it.
 */
class SessionLockViewModel(
    private val recordUserActivity: RecordUserActivity,
    private val observeSessionLock: ObserveSessionLock,
    observeRemovalInterruptions: ObserveVaultCopyRemovalInterruptions = ObserveVaultCopyRemovalInterruptions(),
) : BaseViewModel() {

    /**
     * Not `suspend`, and it launches nothing: this runs on the UI thread for every pointer and key
     * event the window sees, and all it does is store one `Long`.
     */
    fun onUserActivity() = recordUserActivity()

    val removalInterruptions = observeRemovalInterruptions()

    /**
     * Emits once per automatic lock. A manual logout navigates itself and never appears here, so a
     * collector can treat every emission as "send them to the login screen".
     */
    val locks: Flow<Unit> = flow { emitAll(observeSessionLock()) }
}
