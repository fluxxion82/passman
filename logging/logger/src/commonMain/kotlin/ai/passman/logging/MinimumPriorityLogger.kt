package ai.passman.logging

/**
 * Drops log events below [minimumPriority] and forwards the rest to [delegate].
 *
 * Nothing in production binds this. It was written for release builds, on the assumption that a
 * threshold makes warnings and errors safe to ship while debug and verbose output — which records
 * vault paths, keystore file names and user names — is dropped. That assumption did not survive an
 * audit of the warning and error sites: they carry account names and vault labels too, and a
 * threshold filters priority, never content. See
 * `apps/droid/src/release/kotlin/ai/passman/android/di/BuildTypeModule.kt` for the counts, and for
 * the redacting sink that is the recommended route if release diagnostics are revisited. Note also
 * that this filters inside [log], after `KLogger` has already forced the lazy message, so binding
 * it would cost more than it filters.
 *
 * Filtering lives here rather than in KLogger because KLogger fans out to every registered
 * logger; a per-logger threshold lets one sink stay verbose while another does not.
 */
class MinimumPriorityLogger(
    private val delegate: Logger,
    private val minimumPriority: Logger.Priority = Logger.Priority.WARNING,
) : Logger {

    @Suppress("LongParameterList")
    override fun log(
        priority: Logger.Priority,
        explicitTag: String?,
        inferredTag: String,
        message: String?,
        throwable: Throwable?,
        properties: Map<String, String>?,
    ) {
        if (priority.ordinal < minimumPriority.ordinal) return
        delegate.log(priority, explicitTag, inferredTag, message, throwable, properties)
    }
}
