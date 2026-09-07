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

// Hosts the real getFileHandler with the picker short-circuited to [pickedUri], and declares no
// configChanges exactly as MainActivity does, so a recreate here is the one rotation causes there.
class PickerHostActivity : ComponentActivity() {

    @Volatile
    var fileHandler: FileHandler? = null
        private set

    private val registryOwner = object : ActivityResultRegistryOwner {
        override val activityResultRegistry = object : ActivityResultRegistry() {
            override fun <I, O> onLaunch(
                requestCode: Int,
                contract: ActivityResultContract<I, O>,
                input: I,
                options: ActivityOptionsCompat?,
            ) {
                @Suppress("UNCHECKED_CAST")
                dispatchResult(requestCode, pickedUri as O)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setShowWhenLocked(true)
        setTurnScreenOn(true)
        setContent {
            CompositionLocalProvider(LocalActivityResultRegistryOwner provides registryOwner) {
                fileHandler = getFileHandler { stagedPath = it }
            }
        }
    }

    companion object {
        @Volatile
        var pickedUri: Uri? = null

        /** Static because the point of the rotation test is that it outlives one activity. */
        @Volatile
        var stagedPath: String? = null

        fun reset() {
            pickedUri = null
            stagedPath = null
        }
    }
}
