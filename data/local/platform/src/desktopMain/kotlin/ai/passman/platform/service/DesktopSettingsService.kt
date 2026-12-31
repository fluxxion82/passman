package ai.passman.platform.service

import ai.passman.crypto.io.DurableFiles
import ai.passman.logging.KLogger
import ai.passman.domain.settings.model.ShareFileKind
import ai.passman.domain.settings.model.ShareFileRequest
import ai.passman.domain.settings.service.SettingsService
import ai.passman.repo.Platform
import ai.passman.repo.SecretKeyExports
import ai.passman.repo.io.SecureFiles
import java.awt.EventQueue
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import javax.swing.JFileChooser
import javax.swing.JOptionPane
import javax.swing.filechooser.FileSystemView
import kotlin.coroutines.resume
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

class DesktopSettingsService(
    private val clipboard: ExpiringClipboard,
    private val platform: Platform,
) : SettingsService {
    override suspend fun goToBluetoothSettings() {

    }

    /** Expiry, and the rule about only clearing our own clip, live in [ExpiringClipboard]. */
    override suspend fun copyToClipboard(text: String) {
        clipboard.copy(text)
    }

    /** Desktop "share" is save-as: pick a destination, copy the file there. */
    override suspend fun shareFile(request: ShareFileRequest): Boolean = saveFile(
        request,
        confirmReplace = { file ->
            showPrompt(
                "${file.absolutePath} already exists. Replace it?",
                "Replace file?",
                JOptionPane.QUESTION_MESSAGE,
                JOptionPane.YES_NO_OPTION,
            )
        },
        reportInvalid = { message ->
            showPrompt(message, "Cannot save here", JOptionPane.ERROR_MESSAGE)
        },
        choose = ::chooseDestination,
    )

    internal suspend fun saveFile(
        request: ShareFileRequest,
        copy: (File, OutputStream) -> Unit = { source, output -> Files.copy(source.toPath(), output) },
        confirmReplace: suspend (File) -> Boolean = { false },
        reportInvalid: suspend (String) -> Unit = {},
        choose: suspend (File, String) -> File?,
    ): Boolean {
        val source = File(request.filePath)
        try {
            if (!source.isFile) {
                KLogger.e { "shareFile: not a file: ${source.name}" }
                return false
            }
            var suggested = File(source.name)
            while (true) {
                currentCoroutineContext().ensureActive()
                // A cancelled chooser is the user's decision, not a failure.
                suggested = choose(suggested, request.shareTitle) ?: return true
                val target = checkDestination(source, suggested, confirmReplace, reportInvalid) ?: continue
                currentCoroutineContext().ensureActive()
                return copyFile(source, target, request.kind, copy)
            }
        } finally {
            if (request.kind == ShareFileKind.PrivateKey) SecretKeyExports(platform).discard(request.filePath)
        }
    }

    private suspend fun checkDestination(
        source: File,
        destination: File,
        confirmReplace: suspend (File) -> Boolean,
        reportInvalid: suspend (String) -> Unit,
    ): File? = withContext(Dispatchers.IO) {
        val target: File?
        val original: File
        try {
            target = outsideDataDirectory(destination)
            original = source.canonicalFile
        } catch (failure: Exception) {
            if (failure is CancellationException) throw failure
            reportInvalid("Could not verify this location. Choose a different folder.")
            return@withContext null
        }
        if (target == null) {
            reportInvalid("Choose a location outside Passman's data folder to avoid overwriting app files.")
            return@withContext null
        }
        if (target.isDirectory) {
            reportInvalid("Choose a file name instead of a folder.")
            return@withContext null
        }
        if (target == original) {
            reportInvalid("Choose a different name or folder to avoid overwriting the source file.")
            return@withContext null
        }
        // Save mode approves an existing file without asking.
        if (target.exists() && !confirmReplace(target)) return@withContext null
        target
    }

    private suspend fun copyFile(
        source: File,
        target: File,
        kind: ShareFileKind,
        copy: (File, OutputStream) -> Unit,
    ): Boolean {
        return runCatching {
            withContext(Dispatchers.IO) {
                if (kind == ShareFileKind.PublicKeyOnly) {
                    DurableFiles.writePublicFile(target) { output -> copy(source, output) }
                } else {
                    DurableFiles.write(target, onTempCreated = { temp ->
                        if (kind == ShareFileKind.PrivateKey) restrictToOwner(temp)
                    }) { output -> copy(source, output) }
                }
                true
            }
        }.getOrElse {
            if (it is CancellationException) throw it
            KLogger.e(it) { "shareFile: failed to copy ${source.name} to ${target.absolutePath}" }
            false
        }
    }

    private fun outsideDataDirectory(destination: File): File? {
        val data = File(platform.getLocalPath()).toPath().toRealPath()
        val path = destination.toPath().toAbsolutePath()
        var resolved = checkNotNull(path.root)
        // Resolve each existing link before applying ".." or appending a missing parent.
        for (part in path) {
            val next = resolved.resolve(part).normalize()
            if (Files.notExists(next, NOFOLLOW_LINKS)) {
                resolved = next
            } else {
                val real = next.toRealPath()
                // The macOS data volume can expose the same directory under two real paths.
                // A link can bypass several ancestors in one step.
                var ancestor: Path? = real
                while (ancestor != null && ancestor != resolved) {
                    if (Files.isSameFile(ancestor, data)) return null
                    ancestor = ancestor.parent
                }
                resolved = real
            }
            if (resolved.startsWith(data)) return null
        }
        return resolved.toFile()
    }

    private fun restrictToOwner(file: File) {
        try {
            SecureFiles.ownerOnly(file)
        } catch (failure: IOException) {
            // A USB stick may have no permissions to set. The user chose the place, so save there anyway.
            KLogger.w(failure) { "shareFile: could not restrict the exported key to its owner" }
        }
    }

    private suspend fun showPrompt(
        message: String,
        title: String,
        type: Int,
        options: Int = JOptionPane.DEFAULT_OPTION,
    ): Boolean = suspendCancellableCoroutine { continuation ->
        EventQueue.invokeLater {
            if (!continuation.isActive) return@invokeLater
            val answer = runCatching {
                val pane = JOptionPane(message, type, options)
                val dialog = pane.createDialog(null, title)
                continuation.invokeOnCancellation { EventQueue.invokeLater { dialog.dispose() } }
                try {
                    if (continuation.isActive) dialog.isVisible = true
                    pane.value == JOptionPane.YES_OPTION
                } finally {
                    dialog.dispose()
                }
            }
            if (continuation.isActive) continuation.resumeWith(answer)
        }
    }

    /**
     * Swing may only be touched on the AWT event thread, and the caller's dispatcher is not
     * guaranteed to be it. invokeLater + suspension works from any thread — unlike invokeAndWait,
     * which throws when the caller already IS the event thread (Compose desktop's Main).
     */
    private suspend fun chooseDestination(suggested: File, dialogTitle: String): File? =
        suspendCancellableCoroutine { continuation ->
            // Written and read only on the event thread, so the handoff is race-free.
            var openChooser: JFileChooser? = null
            continuation.invokeOnCancellation {
                // Best effort: close a still-showing dialog so it doesn't outlive the caller.
                // showSaveDialog then returns CANCEL_OPTION; the resume is skipped (isActive).
                EventQueue.invokeLater { openChooser?.cancelSelection() }
            }
            EventQueue.invokeLater {
                if (!continuation.isActive) return@invokeLater
                val chosen = runCatching {
                    val parent = suggested.parentFile
                    val folder = when {
                        parent == null -> FileSystemView.getFileSystemView().homeDirectory
                        parent.isDirectory -> parent
                        else -> parent.toPath().normalize().toFile()
                    }
                    val chooser = JFileChooser(folder)
                    chooser.dialogTitle = dialogTitle
                    chooser.selectedFile = File(chooser.currentDirectory, suggested.name)
                    openChooser = chooser
                    if (continuation.isActive && chooser.showSaveDialog(null) == JFileChooser.APPROVE_OPTION) {
                        chooser.selectedFile
                    } else {
                        null
                    }
                }.getOrElse {
                    KLogger.e(it) { "shareFile: save dialog failed" }
                    null
                }
                openChooser = null
                if (continuation.isActive) continuation.resume(chosen)
            }
        }
}
