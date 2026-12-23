package ai.passman.viewmodel.pgp

import ai.passman.viewmodel.base.BaseViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

// Enter the finally block even if the scope is cancelled between the click and dispatch.
@OptIn(DelicateCoroutinesApi::class)
internal fun BaseViewModel.launchPgpSubmission(loading: MutableStateFlow<Boolean>, submit: suspend () -> Unit) {
    if (!loading.compareAndSet(false, true)) return
    viewModelScope.launch(start = CoroutineStart.ATOMIC) {
        try {
            ensureActive()
            submit()
        } finally {
            loading.value = false
        }
    }
}
