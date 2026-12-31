package ai.passman.repo.crypto

import ai.passman.crypto.io.DurableFiles
import ai.passman.logging.KLogger
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.repo.io.SecureFiles
import java.io.File
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions

internal expect val publishKeyFilesByRename: Boolean

/**
 * Exclusive first publication and quarantine claims for the PQ key managers.
 *
 * Desktop can have multiple app processes, so it uses filesystem claims for cross-process
 * exclusion. A lock file in `keystore/<user>/` would need a sync bundle exclusion, and network
 * mounts may refuse advisory `FileLock`.
 */
internal object KeyFilePublishing {

    private val OWNER_ONLY = setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)
    private val renameLock = Any()

    /**
     * Publish [bytes] at [file] if and only if no file exists there — the first-generation path.
     *
     * A `false` return means the name was already claimed: its published identity may
     * already be in a peer's hands, so the caller must discard the key it was about to install and
     * fail the load; the next load reads the winner's file. Never retry with an overwriting write.
     *
     * A zero-length file in the way — a crashed claimer's husk — also loses the claim: reclaiming it
     * needs a check-then-write two racers could both pass. The managers' zero-length quarantine path
     * disposes of the husk on the next load instead.
     *
     * The content is staged and synced under a [DirectoryBundler.TEMP_FILE_SUFFIX] name before
     * publication. Desktop uses `link(2)` to publish the finished file and claim the target in
     * one operation. Android's SELinux policy forbids hard links in app data, so Android checks
     * that the target is absent under an in-process lock and renames the staged file into place.
     * Both paths make the target visible only with its full contents and staged permissions.
     *
     * Writing through `CREATE_NEW` claimed the name and *then* wrote, leaving the target at zero
     * length for the duration of the write. That is indistinguishable from a crashed claimer's husk,
     * so a second process starting up inside that window quarantined a live publisher's file,
     * generated a second identity, and published that instead. The first process finished writing
     * into an unlinked descriptor and handed its caller a keypair that was not on disk, orphaning
     * every peer it then paired with — the one outcome the key managers document as never allowed to
     * happen.
     *
     * A crash now leaves a `.tmp` husk rather than a truncated key file, and the bundler already
     * filters that suffix in both directions, so it never goes on the wire.
     *
     * On desktop, only `UnsupportedOperationException` from the hard-link path enables the
     * original `CREATE_NEW` fallback on volumes without hard-link support. That path still has
     * the window described above.
     */
    fun publishNew(file: File, bytes: ByteArray): Boolean =
        publishNew(file, bytes, useRename = publishKeyFilesByRename)

    internal fun publishNew(
        file: File,
        bytes: ByteArray,
        useRename: Boolean,
        link: (File, File) -> Unit = { target, staged -> Files.createLink(target.toPath(), staged.toPath()) },
    ): Boolean {
        // Owner-only from creation rather than chmod-ed afterwards: `File.createTempFile` opens at
        // 0666 and lets the umask narrow it to 0644, so the old form had an interval in which the
        // file existed world-readable and a *second* call had to succeed to close it.
        val staged = SecureFiles.ownerOnlyTempFile("${file.name}.", DirectoryBundler.TEMP_FILE_SUFFIX, file.parentFile)
        try {
            FileChannel.open(staged.toPath(), StandardOpenOption.WRITE).use { channel ->
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) channel.write(buffer) // write() is allowed to be short
                channel.force(true) // content on stable storage before the name is claimed
            }
            if (useRename) return publishByRename(file, staged)

            return try {
                link(file, staged)
                SecureFiles.ownerOnly(file)
                true
            } catch (_: FileAlreadyExistsException) {
                false
            } catch (e: UnsupportedOperationException) {
                // The only thing that means "this volume cannot do hard links". Anything else is a
                // failure of *this* attempt, and must not be read as a property of the filesystem:
                // the fallback claims the name and then writes, leaving the target zero-length for
                // the duration, which is the husk window a concurrent starter quarantines — and
                // that is how a live publisher's identity gets replaced. It used to catch every
                // Exception, so a transient AccessDeniedException from another process holding the
                // directory momentarily unreadable routed straight into it.
                KLogger.e(e) { "hard links unsupported for ${file.name}; falling back to CREATE_NEW" }
                publishByCreateNew(file, bytes)
            }
        } finally {
            // Reported, not discarded. `delete()` answers with a boolean and every call site here
            // used to throw it away, which is why a stranded staging husk — holding sealed key
            // bytes — showed up only as a test failing on a directory listing, twice, months apart.
            if (staged.exists() && !staged.delete()) {
                KLogger.e { "could not remove the staging file $staged; it holds sealed key material" }
            }
            DurableFiles.syncDirectory(file.parentFile)
        }
    }

    private fun publishByRename(file: File, staged: File): Boolean = synchronized(renameLock) {
        // The check and rename are separate. The key managers serialize first use, and this lock
        // also serializes direct publishers in Android's single app process. Two desktop processes
        // could both pass the check because they would hold separate locks.
        val target = file.toPath()
        if (!Files.notExists(target, NOFOLLOW_LINKS)) return@synchronized false
        Files.move(staged.toPath(), target, ATOMIC_MOVE)
        true
    }

    /** The pre-link publish: claims the name, then writes. Only for volumes without hard links. */
    private fun publishByCreateNew(file: File, bytes: ByteArray): Boolean {
        val channel = try {
            FileChannel.open(file.toPath(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
        } catch (_: FileAlreadyExistsException) {
            return false
        }
        var complete = false
        try {
            SecureFiles.ownerOnly(file) // owner-only before any key-bearing byte is written
            val buffer = ByteBuffer.wrap(bytes)
            while (buffer.hasRemaining()) channel.write(buffer) // write() is allowed to be short
            channel.force(true) // content on stable storage before the claim is reported won
            complete = true
        } finally {
            channel.close()
            // A failed publication must not leave the husk this method itself refuses to reclaim.
            if (!complete) file.delete()
        }
        return true
    }

    /**
     * Claim a fresh quarantine destination for [baseName] in [directory].
     *
     * The name used to be `<base>.corrupt-<currentTimeMillis>` built with no claim at all, and the
     * move onto it uses `REPLACE_EXISTING` — so two quarantines of the same key file within one
     * millisecond silently destroyed the first preserved copy, in the one code path whose entire
     * purpose is not destroying key material. `Files.createFile` is `O_EXCL`: the returned file is
     * guaranteed fresh, and a collision walks to `-1`, `-2`, … until the kernel grants a name. The
     * caller then moves the unreadable key file *onto its own placeholder*, which `REPLACE_EXISTING`
     * makes atomic and safe.
     *
     * [timestamp] is injectable so a test can force the collision; production uses the clock.
     */
    fun claimQuarantineDestination(
        directory: File,
        baseName: String,
        timestamp: Long = System.currentTimeMillis(),
    ): File {
        var attempt = 0
        while (true) {
            val suffix = if (attempt == 0) "" else "-$attempt"
            val candidate = File(directory, "$baseName.corrupt-$timestamp$suffix")
            try {
                // Owner-only as a creation attribute: the unreadable key file is about to be moved
                // onto this placeholder, and a placeholder that is briefly 0644 is a window on the
                // one path whose whole purpose is not losing key material.
                Files.createFile(candidate.toPath(), PosixFilePermissions.asFileAttribute(OWNER_ONLY))
            } catch (_: FileAlreadyExistsException) {
                attempt++
                continue
            } catch (_: UnsupportedOperationException) {
                Files.createFile(candidate.toPath())
                SecureFiles.ownerOnly(candidate)
            }
            return candidate
        }
    }
}
