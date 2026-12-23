package ai.passman.design.dialog

import ai.passman.design.core.PasswordVisibilityToggle
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties

class DialogCredential(val label: String, val value: String)

@Composable
fun CredentialDialog(
    title: String,
    message: String,
    credentials: List<DialogCredential>,
    copyFailed: Boolean,
    confirmLabel: String,
    onConfirm: () -> Unit,
    onCopy: (String) -> Unit,
    onCancel: (() -> Unit)? = null,
) {
    AlertDialog(
        onDismissRequest = { onCancel?.invoke() },
        modifier = Modifier.onPreviewKeyEvent { event ->
            if (event.key != Key.Escape) return@onPreviewKeyEvent false
            if (event.type == KeyEventType.KeyDown) onCancel?.invoke()
            true
        },
        properties = DialogProperties(
            dismissOnBackPress = onCancel != null,
            dismissOnClickOutside = onCancel != null,
        ),
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(title)
                if (copyFailed) {
                    Text(
                        "Copy failed. Use the eye button to show the password and write it down.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(message)
                credentials.forEach { credential ->
                    var visible by remember(credential.value) { mutableStateOf(false) }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(credential.label, Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
                        PasswordVisibilityToggle(
                            visible = visible,
                            onToggle = { visible = !visible },
                            contentDescription = "Toggle ${credential.label} visibility",
                            focusable = true,
                        )
                        TextButton(onClick = { onCopy(credential.value) }) { Text("Copy") }
                    }
                    Text(
                        text = if (visible) credential.value else "•".repeat(credential.value.length),
                        modifier = Modifier.fillMaxWidth(),
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }
        },
        confirmButton = { TextButton(onClick = onConfirm) { Text(confirmLabel) } },
        dismissButton = {
            if (onCancel != null) TextButton(onClick = onCancel) { Text("Cancel") }
        },
    )
}
