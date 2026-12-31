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
    override suspend fun shareFile(request: ShareFileRequest): Boolean = saveFile(request, choose = ::chooseDestination)

    internal suspend fun saveFile(
        request: ShareFileRequest,
        copy: (File, OutputStream) -> Unit = { source, output -> Files.copy(source.toPath(), output) },
        choose: suspend (String, String) -> File?,
    ): Boolean {
        val source = File(request.filePath)
        try {
            if (!source.isFile) {
                KLogger.e { "shareFile: not a file: ${source.name}" }
                return false
            }
            // A cancelled chooser is the user's decision, not a failure.
            val destination = choose(source.name, request.shareTitle) ?: return true
            return copyFile(source, destination, request.kind, copy)
        } finally {
            if (request.kind == ShareFileKind.PrivateKey) SecretKeyExports(platform).discard(request.filePath)
        }
    }

    private suspend fun copyFile(
        source: File,
        destination: File,
        kind: ShareFileKind,
        copy: (File, OutputStream) -> Unit,
    ): Boolean {
        return runCatching {
            withContext(Dispatchers.IO) {
                val target = outsideDataDirectory(destination) ?: return@withContext false
                if (target == source.canonicalFile) {
                    KLogger.e { "shareFile: destination is the source file, nothing to copy" }
                    return@withContext false
                }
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
            KLogger.e(it) { "shareFile: failed to copy ${source.name} to ${destination.absolutePath}" }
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

    /**
     * Swing may only be touched on the AWT event thread, and the caller's dispatcher is not
     * guaranteed to be it. invokeLater + suspension works from any thread — unlike invokeAndWait,
     * which throws when the caller already IS the event thread (Compose desktop's Main).
     */
    private suspend fun chooseDestination(fileName: String, dialogTitle: String): File? =
        suspendCancellableCoroutine { continuation ->
            // Written and read only on the event thread, so the handoff is race-free.
            var openChooser: JFileChooser? = null
            continuation.invokeOnCancellation {
                // Best effort: close a still-showing dialog so it doesn't outlive the caller.
                // showSaveDialog then returns CANCEL_OPTION; the resume is skipped (isActive).
                EventQueue.invokeLater { openChooser?.cancelSelection() }
            }
            EventQueue.invokeLater {
                val chosen = runCatching {
                    val chooser = object : JFileChooser(FileSystemView.getFileSystemView().homeDirectory) {
                        // Save mode approves an existing file without asking.
                        override fun approveSelection() {
                            val file = selectedFile ?: return
                            val target = runCatching { outsideDataDirectory(file) }
                            if (target.getOrNull() == null) {
                                JOptionPane.showMessageDialog(
                                    this,
                                    if (target.isFailure) "Could not verify this location. Choose a different folder."
                                    else "Choose a location outside Passman's data folder to avoid overwriting app files.",
                                    "Cannot save here",
                                    JOptionPane.ERROR_MESSAGE,
                                )
                                return
                            }
                            if (file.exists()) {
                                val replace = JOptionPane.showConfirmDialog(
                                    this,
                                    "${file.name} already exists. Replace it?",
                                    "Replace file?",
                                    JOptionPane.YES_NO_OPTION,
                                )
                                if (replace != JOptionPane.YES_OPTION) return
                            }
                            super.approveSelection()
                        }
                    }
                    chooser.dialogTitle = dialogTitle
                    chooser.selectedFile = File(chooser.currentDirectory, fileName)
                    openChooser = chooser
                    if (chooser.showSaveDialog(null) == JFileChooser.APPROVE_OPTION) {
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
