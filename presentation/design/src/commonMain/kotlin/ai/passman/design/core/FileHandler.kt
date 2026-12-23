package ai.passman.design.core

import androidx.compose.runtime.Composable

interface FileHandler {
    fun openFilePicker()
}

@Composable
expect fun getFileHandler(onFilePathSelected: (String) -> Unit): FileHandler

fun interface RequestFileHandler {
    fun openFilePicker(requestId: String)
}

@Composable
expect fun getRequestFileHandler(onFilePicked: (requestId: String, path: String) -> Unit): RequestFileHandler
