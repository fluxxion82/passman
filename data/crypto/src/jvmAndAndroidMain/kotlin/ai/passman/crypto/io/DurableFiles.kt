package ai.passman.crypto.io

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/**
 * Publishing a freshly written temp file over an irreplaceable target, without ever leaving the
 * target absent.
 *
 * ## Why this is not `File.renameTo`
 *
 * `File.renameTo` is documented to be platform dependent, and on Windows it **fails when the
 * destination already exists**. Every call site that wrote `if (!tmp.renameTo(target)) {
 * target.delete(); tmp.renameTo(target) }` therefore took the delete-then-rename branch as its
 * *normal* path on Windows — which the desktop app ships (`TargetFormat.Msi`). Between the `delete`
 * and the retry the file exists under neither name; a crash there, or a second rename that also
 * fails, destroys the only copy. For a PKCS#12 identity store or a device keyring that is permanent
 * account loss.
 *
 * `Files.move` with `ATOMIC_MOVE` maps to `rename(2)` on POSIX and `MoveFileEx(MOVEFILE_REPLACE_EXISTING)`
 * on Windows. Both replace an existing destination in one step, so there is no instant at which the
 * target is missing.
 *
 * ## Why the directory is fsynced
 *
 * Writers fsync the temp file's *contents* before the move, which is necessary but not sufficient:
 * the rename is a change to the parent **directory**, and on a crash an un-fsynced directory can
 * come back pointing at the old entry (or at nothing) even though the data blocks are safely on
 * disk. Syncing the directory afterwards is what makes the swap itself durable.
 *
 * ## Why it lives in `data:crypto`
 *
 * `data:keystore` and `data:local:platform` both need it and neither depends on the other;
 * `data:crypto` is the deepest module both already depend on. It is file plumbing rather than
 * cryptography, but a second copy of an atomic-move routine is the kind of thing that drifts, and
 * these two copies guard the two files whose loss is unrecoverable.
 */
object DurableFiles {

    /** Matches `DirectoryBundler.TEMP_FILE_SUFFIX` by value; see [write]. */
    private const val TEMP_SUFFIX = ".tmp"

    /**
     * Write [target] by streaming into a sibling temp file, fsyncing it, and atomically replacing.
     *
     * The alternative every caller of this used to open-code is `FileOutputStream(target)`, which
     * truncates the live file before a single new byte exists. For a PKCS#12 keystore or a PGP
     * secret ring that means a throw, a full disk or a power cut leaves a **partial key file where
     * the only copy used to be**. Here a failure cannot reach [target] at all: nothing touches it
     * until the bytes are complete and on disk.
     *
     * A throwing [block] leaves [target] completely untouched — that part is unconditional.
     *
     * The crash guarantee is narrower than it looks, and is written down narrowly on purpose:
     * [replace] falls back to a non-atomic `REPLACE_EXISTING` where the filesystem refuses
     * `ATOMIC_MOVE`, and [syncDirectory] is best-effort. On the filesystems this ships on, [target]
     * is either its old contents or its new contents with nothing in between, across a crash. On one
     * that refuses an atomic move, the replace step itself is not atomic.
     *
     * ## The stream is close-shielded, and that is load-bearing
     *
     * [block] receives a wrapper that ignores `close()`. Callers wrap it — `ArmoredOutputStream` for
     * PGP rings — and an encoder's terminator is often written by its own `close()` rather than by
     * `flush()`: BouncyCastle's armored stream emits its CRC and `-----END-----` footer there, 37
     * bytes that `flush()` alone does not produce. So a caller **must** close its wrapper inside
     * [block], and this must still hold the real descriptor afterwards to fsync it. Without the
     * shield, a caller reaching for `use { }` on a wrapper that cascades would close the descriptor
     * and the fsync below would throw on a dead one.
     *
     * The consequence of getting that ordering wrong is worse than the bug being fixed: a file
     * missing its terminator, written atomically and fsynced, is a corrupt key ring published
     * durably.
     *
     * @param onTempCreated runs on the temp file before [block] writes anything, so permissions can
     *   be applied before key material lands in it. `SecureFiles` lives in `data:repo`, which this
     *   module cannot depend on, so tightening permissions has to be the caller's to pass in.
     */
    fun write(target: File, onTempCreated: (File) -> Unit = {}, block: (OutputStream) -> Unit) {
        val directory = target.parentFile
        directory?.mkdirs()
        // Sibling, so `replace` below gets a same-filesystem move and never silently degrades to its
        // cross-device fallback. The suffix matches DirectoryBundler's TEMP_FILE_SUFFIX by value —
        // it filters crash husks on exactly that string and this module cannot reference the
        // constant. The prefix is padded because createTempFile rejects anything under 3 characters,
        // and a target named `a` would otherwise throw here rather than write.
        val tmp = File.createTempFile("${target.name}.dur", TEMP_SUFFIX, directory)
        onTempCreated(tmp)
        try {
            FileOutputStream(tmp).use { out ->
                block(CloseShield(out))
                out.flush()
                // Before the replace, never after: a rename that reaches disk ahead of the bytes it
                // publishes is precisely the reordering fsync exists to prevent.
                out.fd.sync()
            }
            replace(tmp, target)
        } finally {
            tmp.delete()
        }
    }

    /** Forwards everything but `close`, so the caller's wrapper can close without taking the fd. */
    private class CloseShield(private val delegate: OutputStream) : OutputStream() {
        override fun write(b: Int) = delegate.write(b)
        override fun write(b: ByteArray) = delegate.write(b)
        override fun write(b: ByteArray, off: Int, len: Int) = delegate.write(b, off, len)
        override fun flush() = delegate.flush()
        override fun close() = flush()
    }

    /**
     * Move [source] onto [target], replacing it, without ever leaving [target] absent.
     *
     * Falls back to a plain `REPLACE_EXISTING` move when the filesystem cannot promise atomicity
     * (`AtomicMoveNotSupportedException`, typically a cross-device move). That fallback is still a
     * replace: it never unlinks the target as a separate step, so the "no copy anywhere" window the
     * delete-then-rename idiom opened does not come back.
     *
     * @throws IOException if the move fails. The caller still holds [source]; nothing was destroyed.
     */
    fun replace(source: File, target: File) {
        try {
            Files.move(
                source.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(source.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        syncDirectory(target.parentFile)
    }

    /**
     * Best-effort fsync of [directory]'s own entries, so a rename or create in it survives a power
     * cut rather than only a process crash.
     *
     * Best-effort because there is no portable way to do it: Windows cannot open a directory as a
     * channel at all, and some filesystems reject the force. A failure here means the *ordering*
     * guarantee is weaker than intended, never that the data is wrong, so it must not fail the
     * write that just succeeded.
     */
    fun syncDirectory(directory: File?) {
        if (directory == null) return
        try {
            FileChannel.open(directory.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } catch (_: IOException) {
            // Windows: a directory cannot be opened as a channel. Nothing to do.
        } catch (_: UnsupportedOperationException) {
            // A filesystem provider that does not support directory channels.
        }
    }
}
