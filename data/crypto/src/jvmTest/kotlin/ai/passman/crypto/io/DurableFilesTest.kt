package ai.passman.crypto.io

import java.io.File
import java.io.OutputStream
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * What is actually testable here, and what is not.
 *
 * The bug this replaced was Windows-specific: `File.renameTo` fails onto an existing destination
 * there, so `if (!tmp.renameTo(target)) { target.delete(); tmp.renameTo(target) }` took the
 * delete-then-rename branch as its normal path and left a window with no copy under either name. A
 * POSIX test host cannot observe that at all — `renameTo` simply succeeds — so no assertion below
 * distinguishes the old code from the new one on this machine. These tests pin the contract that
 * makes the Windows path safe (replace an existing target in one call; leave the source alone and
 * the target intact when the move cannot happen) rather than pretending to reproduce the platform.
 */
class DurableFilesTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = Files.createTempDirectory("durable-files").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    @Test
    fun `replace overwrites an existing target and consumes the source`() {
        val target = File(dir, "target").apply { writeText("old") }
        val source = File(dir, "source").apply { writeText("new") }

        DurableFiles.replace(source, target)

        assertContentEquals("new".encodeToByteArray(), target.readBytes())
        assertFalse(source.exists(), "the source must be consumed, not copied")
    }

    @Test
    fun `replace creates a target that does not exist yet`() {
        val target = File(dir, "target")
        val source = File(dir, "source").apply { writeText("fresh") }

        DurableFiles.replace(source, target)

        assertEquals("fresh", target.readText())
    }

    /** A failed move must leave both files exactly as they were; the caller still holds the source. */
    @Test
    fun `replace leaves the target intact when the source is missing`() {
        val target = File(dir, "target").apply { writeText("keep me") }
        val source = File(dir, "never-written")

        assertFailsWith<java.nio.file.NoSuchFileException> { DurableFiles.replace(source, target) }

        assertEquals("keep me", target.readText())
    }

    /** Best-effort by contract: it must never throw, whatever the platform makes of a directory. */
    @Test
    fun `syncDirectory tolerates a null, a missing directory and a plain file`() {
        DurableFiles.syncDirectory(null)
        DurableFiles.syncDirectory(File(dir, "no-such-directory"))
        DurableFiles.syncDirectory(File(dir, "a-file").apply { writeText("x") })
        DurableFiles.syncDirectory(dir)
        assertTrue(dir.isDirectory)
    }

    // --- write ----------------------------------------------------------------------------------

    @Test
    fun `write publishes exactly what the block wrote`() {
        val target = File(dir, "ring.asc")

        DurableFiles.write(target) { it.write("hello".toByteArray()) }

        assertContentEquals("hello".toByteArray(), target.readBytes())
    }

    /**
     * The property the whole task exists for. Today's writers truncate the live file and then write
     * into it, so a throw part-way leaves a partial key file where the only copy used to be.
     */
    @Test
    fun `a throwing block leaves an existing target byte for byte unchanged`() {
        val target = File(dir, "ring.asc")
        target.writeBytes("original".toByteArray())

        assertFailsWith<IllegalStateException> {
            DurableFiles.write(target) { out ->
                out.write("partial".toByteArray())
                error("boom")
            }
        }

        assertContentEquals("original".toByteArray(), target.readBytes())
    }

    @Test
    fun `a throwing block creates no target where there was none`() {
        val target = File(dir, "ring.asc")

        assertFailsWith<IllegalStateException> {
            DurableFiles.write(target) { out ->
                out.write("partial".toByteArray())
                error("boom")
            }
        }

        assertFalse(target.exists())
    }

    /**
     * A crashed write must not leave litter the sync bundler would pick up. Asserted on the whole
     * directory rather than on a name this test knows, so a changed temp naming scheme cannot make
     * it pass vacuously.
     */
    @Test
    fun `no temp survives either outcome`() {
        val target = File(dir, "ring.asc")

        DurableFiles.write(target) { it.write("ok".toByteArray()) }
        assertEquals(listOf("ring.asc"), dir.list()!!.sorted())

        assertFailsWith<IllegalStateException> { DurableFiles.write(target) { error("boom") } }
        assertEquals(listOf("ring.asc"), dir.list()!!.sorted())
    }

    /**
     * The temp has to be a sibling of the target, or `replace` silently takes its cross-device
     * fallback and stops being atomic. Observed from inside the block, because afterwards there is
     * nothing left to look at.
     */
    @Test
    fun `the temp is a sibling of the target and is named tmp`() {
        val target = File(dir, "ring.asc")
        var duringBlock: List<String> = emptyList()

        DurableFiles.write(target) {
            duringBlock = dir.list()!!.sorted()
            it.write("ok".toByteArray())
        }

        val temp = duringBlock.singleOrNull { it != "ring.asc" }
        assertTrue(temp != null && temp.endsWith(".tmp"), "expected a sibling .tmp, saw $duringBlock")
    }

    @Test
    fun `write creates a parent directory that does not exist yet`() {
        val target = File(dir, "keys/alice/ring.asc")

        DurableFiles.write(target) { it.write("ok".toByteArray()) }

        assertContentEquals("ok".toByteArray(), target.readBytes())
    }

    /** `File.createTempFile` rejects a prefix under three characters. */
    @Test
    fun `write handles a one character target name`() {
        val target = File(dir, "a")

        DurableFiles.write(target) { it.write("ok".toByteArray()) }

        assertContentEquals("ok".toByteArray(), target.readBytes())
    }

    /**
     * The close shield. A caller that wraps the stream and closes its wrapper - which is exactly what
     * an armored PGP write does - must not close the descriptor this still has to fsync.
     */
    @Test
    fun `a block that closes the stream it was given still publishes a complete file`() {
        val target = File(dir, "ring.asc")

        DurableFiles.write(target) { out ->
            out.write("hello".toByteArray())
            out.close()
        }

        assertContentEquals("hello".toByteArray(), target.readBytes())
    }

    /**
     * The trap this helper exists to make unreachable, pinned as a contract test rather than left to
     * the PGP suite. An encoder whose terminator is only emitted on `close` must have that close
     * happen before the fsync and the replace - flushing is not enough, and a helper that published
     * at flush time would durably write a file missing its last bytes.
     */
    @Test
    fun `a terminator written on close reaches the published file`() {
        val target = File(dir, "ring.asc")

        DurableFiles.write(target) { out ->
            val wrapper = object : OutputStream() {
                override fun write(b: Int) = out.write(b)
                override fun close() = out.write("-END-".toByteArray())
            }
            wrapper.write("body".toByteArray())
            wrapper.close()
        }

        assertContentEquals("body-END-".toByteArray(), target.readBytes())
    }

    @Test
    fun `onTempCreated runs before the block writes anything`() {
        val target = File(dir, "ring.asc")
        var sizeWhenNotified = -1L

        DurableFiles.write(
            target,
            onTempCreated = { sizeWhenNotified = it.length() },
        ) { it.write("hello".toByteArray()) }

        assertEquals(0L, sizeWhenNotified, "permissions must be applied before any key material lands")
    }
}
