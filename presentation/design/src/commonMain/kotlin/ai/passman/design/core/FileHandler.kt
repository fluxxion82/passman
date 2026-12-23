package ai.passman.design.core

import androidx.compose.runtime.Composable
import androidx.compose.runtime.MutableState

interface FileHandler {
    fun openFilePicker()
}

@Composable
expect fun getFileHandler(onFilePathSelected: (String) -> Unit): FileHandler

fun interface RequestFileHandler {
    fun openFilePicker(newRequestId: () -> String)
}

@Composable
expect fun getRequestFileHandler(onFilePicked: (requestId: String, path: String) -> Unit): RequestFileHandler

internal class PendingPick(private val requestId: MutableState<String?>) {
    fun open(newRequestId: () -> String, launch: () -> Unit) {
        // Allocating a new id would retire the outstanding request in the view model.
        if (requestId.value != null) return

        // A launcher can deliver its result synchronously.
        val id = newRequestId()
        requestId.value = id
        try {
            launch()
        } catch (t: Throwable) {
            if (requestId.value == id) requestId.value = null
            throw t
        }
    }

    fun take(): String? {
        val id = requestId.value
        requestId.value = null
        return id
    }
}
