package ai.passman.repo.io

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Two callers, one directory — the shape the app actually produces.
 *
 * Nothing stops two desktop instances signing in as the same user; there is no single-instance
 * lock, which is why the key publishing below this uses `O_EXCL` rather than a lock file. So every
 * key write runs `ownerOnlyDir` on `keystore/<user>/` while another process may be doing the same,
 * and these tests are that situation rather than a synthetic one.
 *
 * They fail against the `File.setReadable`/`setWritable`/`setExecutable` sequence this replaced, at
 * roughly one round in twenty — not reliably enough to catch by running the suite, which is how the
 * defect survived two separate intermittent failures being investigated and shrugged off.
 */
class SecureFilesTest {

    private val dir: File = Files.createTempDirectory("secure-files-test").toFile()

    @AfterTest
    fun tearDown() {
        dir.listFiles()?.forEach { it.delete() }
        dir.delete()
    }

    private fun mode(file: File): Set<PosixFilePermission> = Files.getPosixFilePermissions(file.toPath())

    @Test
    fun `a directory ends owner-only`() {
        SecureFiles.ownerOnlyDir(dir)

        assertEquals(
            setOf(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.OWNER_EXECUTE,
            ),
            mode(dir),
        )
    }

    @Test
    fun `a file ends owner-only and loses the umask's group and world bits`() {
        val file = File.createTempFile("staged.", ".tmp", dir)

        SecureFiles.ownerOnly(file)

        assertEquals(setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), mode(file))
    }

    /**
     * The read-modify-write race, and the one that left a *lasting* wrong mode.
     *
     * Each `File.setX` call stats, computes and writes back, so two of them on one directory can
     * interleave to write a stale mode last — and that mode outlives both callers. A directory left
     * at `-wx------` still opens `hybrid.key` by name, because that needs only `x` on the parent,
     * while `listFiles()` returns null because `opendir` needs `r`. That is exactly how this test
     * suite failed on 2026-08-21 and twice again on 2026-09-01, each time after both racers had
     * returned and each time blamed on something else.
     */
    @Test
    fun `concurrent callers cannot leave the directory on a stale mode`() {
        val rounds = 500
        val expected = setOf(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
            PosixFilePermission.OWNER_EXECUTE,
        )
        val wrong = AtomicInteger()
        val barrier = CyclicBarrier(2)

        repeat(rounds) {
            Files.setPosixFilePermissions(dir.toPath(), setOf(PosixFilePermission.OWNER_READ))
            val threads = List(2) {
                thread {
                    barrier.await()
                    SecureFiles.ownerOnlyDir(dir)
                }
            }
            threads.forEach { it.join() }
            if (mode(dir) != expected) wrong.incrementAndGet()
        }

        assertEquals(
            0,
            wrong.get(),
            "the directory was left on a mode neither caller asked for in ${wrong.get()} of $rounds rounds",
        )
    }

    /**
     * The transient window, and the one that stranded staging temps.
     *
     * While one caller was between clearing a permission for everybody and restoring it for the
     * owner, the directory had no permissions at all, so another caller's `delete()` returned false
     * — silently, because every call site discarded that boolean — and its temp survived. The same
     * window failed `createTempFile` and `listFiles()` outright.
     */
    @Test
    fun `a concurrent caller never blocks ordinary work in the directory`() {
        val stop = java.util.concurrent.atomic.AtomicBoolean(false)
        val failures = AtomicInteger()
        val attempts = AtomicInteger()

        val chmod = thread { while (!stop.get()) SecureFiles.ownerOnlyDir(dir) }
        val worker = thread {
            while (!stop.get()) {
                attempts.incrementAndGet()
                runCatching {
                    val temp = File.createTempFile("staged.", ".tmp", dir)
                    if (!temp.delete()) failures.incrementAndGet()
                    if (dir.listFiles() == null) failures.incrementAndGet()
                }.onFailure { failures.incrementAndGet() }
            }
        }
        Thread.sleep(1_000)
        stop.set(true)
        chmod.join()
        worker.join()

        assertTrue(attempts.get() > 100, "the worker barely ran (${attempts.get()}); the test proves nothing")
        assertEquals(
            0,
            failures.get(),
            "${failures.get()} of ${attempts.get()} operations failed while another caller set permissions",
        )
    }
}
