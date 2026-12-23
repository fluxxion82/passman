package ai.passman.screens.ui.password

import ai.passman.design.dialog.CredentialDialog
import ai.passman.design.dialog.DialogCredential
import ai.passman.viewmodel.credential.CredentialPrompt
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import kotlinx.coroutines.flow.StateFlow

@Composable
internal fun CredentialPromptDialog(
    prompt: StateFlow<CredentialPrompt?>,
    copyFailed: StateFlow<Boolean>,
    onConfirm: (CredentialPrompt) -> Unit,
    onCopy: (String) -> Unit,
    onCancel: () -> Unit,
) {
    val current = prompt.collectAsState().value ?: return
    val multiple = current.credentials.size > 1
    val title: String
    val message: String
    when (current) {
        is CredentialPrompt.KeepBeforeCreating -> {
            title = if (multiple) "Keep your generated passwords" else "Keep your generated password"
            val instruction = if (multiple) "Copy each password" else "Copy the current password"
            message = "You used the password generator on this form. $instruction and paste it somewhere safe now. " +
                "The clipboard may be cleared after a short time. If the app locks or this screen closes " +
                "before a password is saved, Passman cannot show it again."
        }
        is CredentialPrompt.SaveUnconfirmed -> if (current.saveAttempted) {
            title = if (multiple) "Password saves unconfirmed" else "Password save unconfirmed"
            message = if (multiple) {
                "${current.publicationMessage} Passman could not confirm which of these passwords reached your " +
                    "password list. Any of them may already be there. Check the list before adding them by hand."
            } else {
                "${current.publicationMessage} Passman could not confirm that the password reached your password list. " +
                    "It may or may not be there. Check the list before adding it by hand."
            }
        } else {
            title = if (multiple) "Passwords not saved" else "Password not saved"
            val skipped = if (multiple) "These passwords were" else "The password was"
            message = "${current.publicationMessage} $skipped not added to your password list."
        }
    }
    key(current) {
        val failed by copyFailed.collectAsState()
        CredentialDialog(
            title = title,
            message = message,
            credentials = current.credentials.map { DialogCredential(it.label, it.value) },
            copyFailed = failed,
            confirmLabel = if (multiple) "I have kept them" else "I have kept it",
            onConfirm = { onConfirm(current) },
            onCopy = onCopy,
            onCancel = if (current is CredentialPrompt.KeepBeforeCreating) onCancel else null,
        )
    }
}
