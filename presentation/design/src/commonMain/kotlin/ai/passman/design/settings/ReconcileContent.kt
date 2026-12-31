package ai.passman.design.settings

import ai.passman.design.core.button.PassmanPrimaryButton
import ai.passman.design.dialog.ConfirmDeleteDialog
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog

private enum class Confirmation(
    val title: String,
    val message: String,
    val confirmLabel: String,
) {
    OVERWRITE(
        title = "Overwrite this device's vault?",
        message = "The received side is kept and the vault on this device is replaced. Entries that exist only " +
            "on this device are removed, and changes you make here before the overwrite finishes are replaced " +
            "too. If several vaults are waiting, Passman tries the newest first. After one replaces your vault, " +
            "older copies that can be opened are discarded. Unreadable copies are kept.",
        confirmLabel = "Overwrite",
    ),
    DISCARD(
        title = "Discard received vaults?",
        message = "This tries to delete every received vault this screen can act on, including copies left by " +
            "an interrupted transfer or reconcile. Some may have arrived while another account was signed in. " +
            "The vault you are using on this device is not changed.",
        confirmLabel = "Discard",
    ),
}

@Composable
fun ReconcileContent(
    onMerge: () -> Unit,
    onOverwrite: () -> Unit,
    onDelete: () -> Unit,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
    errorMessage: String = "",
) {
    var confirmation by remember { mutableStateOf<Confirmation?>(null) }
    val pending = confirmation
    if (pending != null) {
        ConfirmDeleteDialog(
            title = pending.title,
            message = pending.message,
            confirmLabel = pending.confirmLabel,
            onConfirm = {
                confirmation = null
                when (pending) {
                    Confirmation.OVERWRITE -> onOverwrite()
                    Confirmation.DISCARD -> onDelete()
                }
            },
            onDismiss = { confirmation = null },
        )
        return
    }

    Dialog(
        onDismissRequest = { onDismiss() }
    ) {
        Column(
            modifier = modifier
                .background(MaterialTheme.colorScheme.surface)
                .padding(10.dp),
        ) {
            Text(
                modifier = Modifier.padding(8.dp),
                text = "A conflict was detected. The password database received has a conflict with an existing user account. Choose the following option to reconcile the conflict.",
                style = MaterialTheme.typography.bodyLarge,
                textAlign = TextAlign.Start,
                overflow = TextOverflow.Ellipsis,
            )

            if (errorMessage.isNotEmpty()) {
                Text(
                    modifier = Modifier.padding(8.dp),
                    text = errorMessage,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                    textAlign = TextAlign.Start,
                )
            }

            // Three parallel choices, so all three take the standard primary button: the old
            // raw primary fill had no edge against the white dialog surface (2.12:1).
            PassmanPrimaryButton(
                text = "Merge",
                onClick = onMerge,
                modifier = Modifier.fillMaxWidth(),
            )

            PassmanPrimaryButton(
                text = "Overwrite",
                onClick = { confirmation = Confirmation.OVERWRITE },
                modifier = Modifier.fillMaxWidth(),
            )

            PassmanPrimaryButton(
                text = "Discard received vaults",
                onClick = { confirmation = Confirmation.DISCARD },
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}
