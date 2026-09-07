package ai.passman.android.platform.service

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/** Stands in for the foreground activity, keeping the chooser Intent instead of launching it. */
class ShareCaptureActivity : Activity() {

    @Volatile
    var started: Intent? = null
        private set

    override fun startActivity(intent: Intent) {
        started = intent
    }

    override fun startActivity(intent: Intent, options: Bundle?) {
        started = intent
    }
}
