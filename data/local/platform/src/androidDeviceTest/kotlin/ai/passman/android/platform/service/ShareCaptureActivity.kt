package ai.passman.android.platform.service

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/**
 * Stands in for the foreground activity [ActivityProvider] hands the chooser to, and keeps the
 * Intent instead of launching it — the share sheet is a system UI no test can dismiss reliably.
 */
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
