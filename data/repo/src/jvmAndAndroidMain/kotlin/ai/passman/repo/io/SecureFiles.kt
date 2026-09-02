package ai.passman.repo.io

import ai.passman.logging.KLogger
import java.io.File
import java.io.IOException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions

/**
 * Owner-only permissions, set in **one** call.
 *
 * ## Why not `File.setReadable`/`setWritable`/`setExecutable`
 *
 * That API can only touch one permission class per call, so "owner-only" had to be approximated
 * with six of them — `setReadable(false, false)` to clear the bit for everybody, then
 * `setReadable(true, true)` to hand it back to the owner, and the same for write and execute.
 *
 * Two things are wrong with that, and both were measured rather than reasoned about.
 *
 * **It passes through no permissions at all.** `setX(false, false)` clears the bit for the owner
 * too. Between the two calls the directory is not merely unwritable, it is untraversable, and every
 * operation anything else attempts on it fails. Three seconds of this helper looping against
 * ordinary file work in the same directory: 746 `delete()` calls returned false (leaving 746 files
 * behind), 1640 `createTempFile` calls threw, and 530 `listFiles()` calls returned null.
 *
 * **Each call is a read-modify-write.** `setX` stats the file, computes a new mode and writes it
 * back, so two callers on one directory can interleave such that a *stale* mode is written last —
 * and that one persists after both have returned. A directory left at `-wx------` still serves
 * `hybrid.key` (opening a file needs only `x` on the parent) while `listFiles()` returns null,
 * because `opendir` needs `r`. In 20000 rounds of two threads running the old sequence to
 * completion, 918 ended on the wrong mode and 519 could no longer be listed.
 *
 * Between them those produced three separate intermittent failures of
 * `HybridKeyManagerTest.getKeyPair_twoManagersRacingFirstUseNeverHandOutAKeyThatIsNotOnDisk` — a
 * leaked staging temp, a null directory listing, and both racers failing to publish at all — at
 * roughly 3 in 40 runs, with no artificial load. In the app that is two desktop instances signing
 * in as the same user, which nothing prevents: there is no single-instance lock.
 *
 * ## What this does instead
 *
 * One `setPosixFilePermissions`, which writes an **absolute** mode. It never dips below the target,
 * so there is no window; and it never reads the current mode, so concurrent callers converge
 * instead of racing. Both failure modes die by construction rather than becoming less likely.
 *
 * The nine permission bits are all it writes — a setgid or sticky bit would be cleared where the old
 * sequence preserved it. Neither has any business on an app-owned key directory, but it is a
 * difference rather than nothing.
 */
object SecureFiles {

    private val OWNER_FILE = setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)

    /** Directories need `x` as well, or nothing can be opened through them. */
    private val OWNER_DIR = OWNER_FILE + PosixFilePermission.OWNER_EXECUTE

    /**
     * Restrict [file] to owner read/write (0600). **Throws** if it cannot.
     *
     * Fatal on purpose. Every caller runs this on a file it is about to write key material into,
     * and `File.createTempFile` creates at 0644 under a normal umask — so this call is the only
     * thing standing between sealed private keys and a world-readable file, not a belt-and-braces
     * tightening of something already private. Returning quietly is how 156 of 2637 staged files in
     * the measurement above ended up holding key bytes at 0644.
     */
    fun ownerOnly(file: File) {
        setMode(file, OWNER_FILE)
    }

    /**
     * Restrict [dir] to owner read/write/traverse (0700). Logs rather than throws.
     *
     * Not fatal, because unlike [ownerOnly] this is a repair rather than a precondition: callers run
     * it on every write to tighten a directory an older build or a permissive restore may have left
     * open, and the file inside is separately locked down by [ownerOnly] regardless. Failing the
     * write would turn a directory that is merely too permissive into a login that does not work.
     */
    fun ownerOnlyDir(dir: File) {
        try {
            setMode(dir, OWNER_DIR)
        } catch (e: IOException) {
            KLogger.w(e) { "could not restrict $dir to its owner; it may be readable by other accounts" }
        }
    }

    /**
     * A temp file in [directory] that is owner-only **from creation**.
     *
     * `File.createTempFile` opens with mode 0666 and lets the umask narrow it, which on a normal
     * account means 0644 — so the file exists world-readable until a separate chmod lands, and
     * every caller here creates it precisely to write key material into. `Files.createTempFile`
     * takes the permissions as a creation attribute, so there is no interval to lose a race in and
     * no second call that has to succeed.
     *
     * The generated name is prefix + digits + suffix either way, so the `.tmp` filter that keeps
     * these husks out of a sync bundle is unaffected.
     */
    fun ownerOnlyTempFile(prefix: String, suffix: String, directory: File): File = try {
        Files.createTempFile(directory.toPath(), prefix, suffix, PosixFilePermissions.asFileAttribute(OWNER_FILE))
            .toFile()
    } catch (_: UnsupportedOperationException) {
        // Windows again. The file lands in a directory the app owns, which is the protection there.
        File.createTempFile(prefix, suffix, directory)
    }

    /**
     * Create [dir] and its parents, owner-only from creation.
     *
     * `mkdirs()` applies the umask — 0755 on a normal account — and leaves the directory readable
     * to everyone until [ownerOnlyDir] follows it. Passing the mode as a creation attribute closes
     * that, and unlike `mkdirs()` this reports why it failed rather than returning false.
     */
    fun ownerOnlyDirs(dir: File) {
        try {
            Files.createDirectories(dir.toPath(), PosixFilePermissions.asFileAttribute(OWNER_DIR))
        } catch (_: UnsupportedOperationException) {
            dir.mkdirs()
        } catch (_: FileAlreadyExistsException) {
            // Already there. The mode is then whatever it was, which is ownerOnlyDir's business.
        }
        ownerOnlyDir(dir)
    }

    /**
     * @return true when the mode was applied, false when the filesystem has no POSIX permissions.
     *
     * False is Windows, where this is a documented no-op. The old sequence was one there too: NTFS
     * has no owner/group/other bits for `setReadable` to move, and `setWritable` only toggles the
     * read-only attribute — which the very next call in the sequence put back. Keeping it would
     * preserve a flicker of that attribute and nothing else.
     */
    private fun setMode(file: File, mode: Set<PosixFilePermission>): Boolean = try {
        Files.setPosixFilePermissions(file.toPath(), mode)
        true
    } catch (_: UnsupportedOperationException) {
        false
    }
}
