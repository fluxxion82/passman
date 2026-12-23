package ai.passman.design.pgp

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier

@Composable
fun DeleteKeyContent(
    isError: Boolean,
    errorMessage: String,
    onConfirmDeleteClick: () -> Unit,
    onCancelClick: () -> Unit,
    modifier: Modifier = Modifier,
    isLoading: Boolean = false,
) {
    if (isError || errorMessage.isNotBlank()) {
        AlertDialog(
            modifier = modifier,
            onDismissRequest = { if (!isLoading) onCancelClick() },
            title = { Text("Couldn't delete key") },
            text = { Text(errorMessage) },
            confirmButton = {
                TextButton(onClick = onCancelClick, enabled = !isLoading) { Text("Close") }
            },
        )
    } else {
        AlertDialog(
            modifier = modifier,
            onDismissRequest = { if (!isLoading) onCancelClick() },
            title = { Text("Delete key pair?") },
            text = {
                Text(
                    "This deletes the public and secret key. Data encrypted to this key can no longer be decrypted. " +
                        "Sync can restore this file from another device.",
                )
            },
            confirmButton = {
                TextButton(onClick = onConfirmDeleteClick, enabled = !isLoading) {
                    Text("Delete key", color = if (isLoading) LocalContentColor.current else MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = onCancelClick, enabled = !isLoading) { Text("Cancel") }
            },
        )
    }
}
