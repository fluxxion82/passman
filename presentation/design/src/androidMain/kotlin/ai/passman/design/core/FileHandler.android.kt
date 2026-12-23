package ai.passman.design.core

import ai.passman.logging.KLogger
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalContext
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.coroutineContext
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

private const val MAX_PICKED_BYTES = 64L * 1024 * 1024
private val STAGING_TIMEOUT = 2.minutes

private const val UNREADABLE = "That file could not be read."
private const val TOO_LARGE = "That file is larger than 64 MB."
private const val TOO_SLOW = "Reading that file took too long."
private const val SESSION_ENDED = "The file was discarded when the session ended."

class AndroidFileHandler(
    private val launcher: ActivityResultLauncher<String>,
) : FileHandler {
    override fun openFilePicker() {
        launcher.launch("*/*")
    }
}

internal sealed interface PickResult {
    data class Staged(val file: File) : PickResult
    data class Failed(val message: String) : PickResult
}

private val stagingLock = Any()
private var stagingGeneration = 0

// Never a DisposableEffect: MainActivity declares no configChanges, so rotation would take a
// staged file the view model that survives it still points at.
fun clearStagedPicks(context: Context) {
    synchronized(stagingLock) {
        stagingGeneration++
        File(context.cacheDir, PICKED_FILES_DIR).deleteRecursively()
    }
}

@Composable
actual fun getFileHandler(onFilePathSelected: (String) -> Unit): FileHandler {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val latest = rememberUpdatedState(onFilePathSelected)
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.stagePick(context, uri) { path -> latest.value.invoke(path) }
    }
    return remember { AndroidFileHandler(launcher) }
}

@Composable
actual fun getRequestFileHandler(onFilePicked: (requestId: String, path: String) -> Unit): RequestFileHandler {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val latest = rememberUpdatedState(onFilePicked)
    val pendingId = rememberSaveable { mutableStateOf<String?>(null) }
    val pending = remember { PendingPick(pendingId) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        // Another picker can open while this document is still staging.
        val requestId = pending.take()
        if (requestId == null || uri == null) return@rememberLauncherForActivityResult
        scope.stagePick(context, uri) { path -> latest.value.invoke(requestId, path) }
    }
    return remember {
        RequestFileHandler { newRequestId ->
            pending.open(newRequestId) { launcher.launch("*/*") }
        }
    }
}

private fun CoroutineScope.stagePick(context: Context, uri: Uri, onStaged: (String) -> Unit) {
    launch {
        // Cancellable, so rotation both loses the pick and takes the half-written plaintext with
        // it: this scope is dead by the time a NonCancellable copy would have resumed anyway.
        when (val result = withContext(Dispatchers.IO) { stagePickedDocument(context, uri) }) {
            is PickResult.Staged -> onStaged(result.file.absolutePath)
            is PickResult.Failed -> Toast.makeText(context, result.message, Toast.LENGTH_LONG).show()
        }
    }
}

internal suspend fun stagePickedDocument(context: Context, uri: Uri): PickResult {
    val root = File(context.cacheDir, PICKED_FILES_DIR)
    val generation = synchronized(stagingLock) { stagingGeneration }
    val dir = try {
        root.mkdirs()
        Files.createTempDirectory(root.toPath(), "pick-").toFile()
    } catch (t: Throwable) {
        if (t is CancellationException) throw t
        KLogger.e(t) { "file picker: no staging directory" }
        return PickResult.Failed(UNREADABLE)
    }

    val result = try {
        val file = File(dir, safePickedName(queryDisplayName(context, uri)))
        check(file.canonicalFile.parentFile == dir.canonicalFile) { "staged name escapes its directory" }
        val input = context.contentResolver.openInputStream(uri)
        if (input == null) {
            PickResult.Failed(UNREADABLE)
        } else {
            withTimeoutOrNull(STAGING_TIMEOUT) { copyDocument(input, file) } ?: PickResult.Failed(TOO_SLOW)
        }
    } catch (t: Throwable) {
        dir.deleteRecursively()
        if (t is CancellationException) throw t
        KLogger.e(t) { "file picker: staging failed" }
        return PickResult.Failed(UNREADABLE)
    }

    if (result !is PickResult.Staged) {
        dir.deleteRecursively()
        return result
    }
    // A sweep may have run while this was copying, and its whole point is that no staged plaintext
    // outlives the session - so drop what was just written rather than publish it after the logout.
    synchronized(stagingLock) {
        if (stagingGeneration != generation) {
            dir.deleteRecursively()
            return PickResult.Failed(SESSION_ENDED)
        }
    }
    return result
}

private suspend fun copyDocument(input: InputStream, target: File): PickResult {
    // Closed from the cancelling thread as well: a provider parked in read() would otherwise hold
    // the descriptor, and the bytes, past both the timeout and the sweep a logout runs.
    val closeOnCancel = coroutineContext.job.invokeOnCompletion { runCatching { input.close() } }
    return try {
        val complete = input.use { source ->
            target.outputStream().use { sink -> source.copyAtMost(sink, MAX_PICKED_BYTES) }
        }
        if (complete) PickResult.Staged(target) else PickResult.Failed(TOO_LARGE)
    } finally {
        closeOnCancel.dispose()
    }
}

private fun queryDisplayName(context: Context, uri: Uri): String? =
    context.contentResolver
        .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
        ?.use { cursor ->
            // -1 when the provider publishes no such column, and getString(-1) throws.
            val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (index >= 0 && cursor.moveToFirst() && !cursor.isNull(index)) cursor.getString(index) else null
        }

/** False when the source exceeds [limit] - a provider can otherwise stream into cacheDir forever. */
private suspend fun InputStream.copyAtMost(out: OutputStream, limit: Long): Boolean {
    val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
    var total = 0L
    while (true) {
        coroutineContext.ensureActive()
        val read = read(buffer)
        if (read < 0) return true
        total += read
        if (total > limit) return false
        out.write(buffer, 0, read)
    }
}
