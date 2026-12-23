package ai.passman.design.core

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.runtime.CompositionLocalProvider
import androidx.core.app.ActivityOptionsCompat
import java.util.concurrent.LinkedBlockingQueue

// Hosts the real file handlers with the picker short-circuited to [pickedUri], and declares no
// configChanges exactly as MainActivity does, so a recreate here is the one rotation causes there.
class PickerHostActivity : ComponentActivity() {

    @Volatile
    var fileHandler: FileHandler? = null
        private set

    @Volatile
    var requestFileHandler: RequestFileHandler? = null
        private set

    var deferResult = false

    private val registryOwner = object : ActivityResultRegistryOwner {
        override val activityResultRegistry = object : ActivityResultRegistry() {
            override fun <I, O> onLaunch(
                requestCode: Int,
                contract: ActivityResultContract<I, O>,
                input: I,
                options: ActivityOptionsCompat?,
            ) {
                launchCount++
                if (deferResult) {
                    deferredRequestCode = requestCode
                    return
                }
                @Suppress("UNCHECKED_CAST")
                dispatchResult(requestCode, pickedUri as O)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        registryOwner.activityResultRegistry.onRestoreInstanceState(savedInstanceState?.getBundle(REGISTRY_STATE))
        setShowWhenLocked(true)
        setTurnScreenOn(true)
        setContent {
            CompositionLocalProvider(LocalActivityResultRegistryOwner provides registryOwner) {
                fileHandler = getFileHandler { stagedPath = it }
                requestFileHandler = getRequestFileHandler { requestId, path ->
                    stagedRequests.offer(requestId to path)
                }
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        val registryState = Bundle()
        registryOwner.activityResultRegistry.onSaveInstanceState(registryState)
        outState.putBundle(REGISTRY_STATE, registryState)
    }

    fun deliverDeferredResult(uri: Uri) {
        val code = checkNotNull(deferredRequestCode)
        deferredRequestCode = null
        check(registryOwner.activityResultRegistry.dispatchResult(code, uri))
    }

    companion object {
        private const val REGISTRY_STATE = "pickerRegistry"
        private var deferredRequestCode: Int? = null
        val stagedRequests = LinkedBlockingQueue<Pair<String, String>>()

        @Volatile
        var launchCount = 0
            private set

        @Volatile
        var pickedUri: Uri? = null

        /** Static because the point of the rotation test is that it outlives one activity. */
        @Volatile
        var stagedPath: String? = null

        fun reset() {
            deferredRequestCode = null
            launchCount = 0
            stagedRequests.clear()
            pickedUri = null
            stagedPath = null
        }
    }
}
