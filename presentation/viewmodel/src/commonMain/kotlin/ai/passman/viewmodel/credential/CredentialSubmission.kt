package ai.passman.viewmodel.credential

import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.password.AddPassword
import ai.passman.domain.settings.CopyToClipboard
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class SubmittedCredential internal constructor(
    val label: String,
    val value: String,
    internal val generated: Boolean,
    internal val entry: AddPassword.EntryData?,
)

sealed class CredentialPrompt(val credentials: List<SubmittedCredential>) {
    class KeepBeforeCreating internal constructor(credentials: List<SubmittedCredential>) : CredentialPrompt(credentials)

    class SaveUnconfirmed internal constructor(
        credentials: List<SubmittedCredential>,
        val publicationMessage: String,
        /** False when saving was skipped because it is unknown whether there is anything to save it for. */
        val saveAttempted: Boolean,
    ) : CredentialPrompt(credentials)
}

internal class PasswordProvenance {
    private var typed = ""
    private var sawGenerated = false

    fun hasSeenGenerated(value: String): Boolean {
        if (value.isNotEmpty() && value != typed) sawGenerated = true
        return sawGenerated
    }

    fun isGenerated(value: String): Boolean = hasSeenGenerated(value) && value.isNotEmpty()

    fun onTyped(previous: String, next: String) {
        // Undo can restore any earlier generated value, even after clearing the field.
        hasSeenGenerated(previous)
        typed = next
    }

    fun clear() {
        typed = ""
        sawGenerated = false
    }
}

internal class CredentialSubmission(
    private val addPassword: AddPassword,
    private val copyToClipboard: CopyToClipboard,
) {
    private val acknowledged = mutableSetOf<String>()
    private val current = MutableStateFlow<CredentialPrompt?>(null)
    val prompt: StateFlow<CredentialPrompt?> = current.asStateFlow()
    private val failedCopy = MutableStateFlow(false)
    val copyFailed = failedCopy.asStateFlow()
    private var pending: (() -> Unit)? = null
    var cleared = false
        private set

    fun start(credentials: List<SubmittedCredential>, create: () -> Unit) {
        if (cleared || current.value != null) return
        val toKeep = credentials.filter { it.generated && it.value !in acknowledged }
        if (toKeep.isEmpty()) {
            create()
        } else {
            pending = create
            current.value = CredentialPrompt.KeepBeforeCreating(toKeep)
        }
    }

    fun confirm(prompt: CredentialPrompt) {
        if (current.value !== prompt) return
        if (prompt is CredentialPrompt.KeepBeforeCreating) {
            prompt.credentials.forEach { acknowledged.add(it.value) }
        }
        val resume = pending
        dismiss()
        resume?.invoke()
    }

    fun cancel() {
        if (current.value is CredentialPrompt.KeepBeforeCreating) dismiss()
    }

    fun copy(scope: CoroutineScope, value: String) {
        val prompt = current.value ?: return
        scope.launch {
            if (current.value !== prompt) return@launch
            val result = catchingCancellable { copyToClipboard(value) }
            if (current.value === prompt) failedCopy.value = result.isFailure
        }
    }

    /**
     * Tries each requested insertion at most once, after the key or keystore exists. A false result or an
     * exception, `CancellationException` included, leaves that credential unconfirmed: the write may
     * have succeeded, so it is never tried again. What happens to the remaining credentials depends
     * on who was cancelled:
     *
     * - Only the insertion was interrupted and the submitting coroutine is still active. The
     *   cancellation is absorbed and the remaining insertions are still attempted.
     * - The submitting coroutine itself is cancelled. Once that is seen no further insertion starts,
     *   and every requested credential not already confirmed is unconfirmed. If there are any,
     *   the recovery prompt is set, without suspending. This function then returns normally instead of
     *   rethrowing; the job still completes as cancelled, so callers must check for cancellation
     *   before starting new work.
     *
     * On a live form, [onComplete] runs at once if every requested insertion was confirmed, otherwise
     * only when the user acknowledges the prompt. Once the form is cleared, no further insertion
     * starts, no prompt appears and [onComplete] is not called.
     *
     * The prompt does not outlive the form. Callers must submit through [start], which makes the user
     * acknowledge generated credentials before creation, and must not create the artifact again.
     */
    suspend fun saveAfterPublication(
        credentials: List<SubmittedCredential>,
        publicationMessage: String,
        onComplete: () -> Unit,
    ) {
        val unconfirmed = mutableListOf<SubmittedCredential>()
        val context = currentCoroutineContext()
        for (credential in credentials) {
            if (cleared) return
            val entry = credential.entry ?: continue
            val saved = context.isActive && runCatching { addPassword(entry) }.getOrDefault(false)
            if (!saved) unconfirmed.add(credential)
        }
        if (unconfirmed.isEmpty()) {
            if (!cleared) onComplete()
        } else {
            showUnconfirmed(unconfirmed, publicationMessage, onComplete = onComplete)
        }
    }

    fun showUnconfirmed(
        credentials: List<SubmittedCredential>,
        publicationMessage: String,
        saveAttempted: Boolean = true,
        onComplete: (() -> Unit)? = null,
    ) {
        if (cleared) return
        pending = onComplete
        current.value = CredentialPrompt.SaveUnconfirmed(credentials, publicationMessage, saveAttempted)
    }

    private fun dismiss() {
        pending = null
        failedCopy.value = false
        current.value = null
    }

    fun clear() {
        cleared = true
        dismiss()
        acknowledged.clear()
    }
}
