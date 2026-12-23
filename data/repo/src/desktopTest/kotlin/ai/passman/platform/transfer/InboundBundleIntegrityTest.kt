package ai.passman.platform.transfer

import ai.passman.crypto.io.ArtifactDirectoryLock
import ai.passman.crypto.io.DurableFiles
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import org.junit.Assume.assumeTrue

class InboundBundleIntegrityTest {
    private lateinit var root: File
    private lateinit var destDir: File

    @BeforeTest
    fun setUp() {
        root = Files.createTempDirectory("inbound-bundle-test").toFile()
        destDir = File(root, "alice").apply { mkdirs() }
        File(destDir, "live.asc").writeText("local")
    }

    @AfterTest
    fun tearDown() {
        root.deleteRecursively()
    }

    @Test
    fun unbundle_rejectsNonZipBytes() {
        assertRejected("this is plain text, not a zip archive".toByteArray(), "non-ZIP bytes")
    }

    @Test
    fun unbundle_rejectsZeroLengthBytes() {
        assertRejected(byteArrayOf(), "zero bytes without a ZIP end record")
    }

    @Test
    fun unbundle_rejectsTruncationBeforeSecondHeader() {
        assertRejected(TwoEntryZip().beforeSecondHeader, "a ZIP cut after the first complete entry")
    }

    @Test
    fun unbundle_rejectsMissingCentralDirectory() {
        assertRejected(TwoEntryZip().beforeCentralDirectory, "a ZIP missing its central directory")
    }

    @Test
    fun unbundle_rejectsTruncationInsideSecondEntry() {
        assertRejected(TwoEntryZip().insideSecondEntry, "a ZIP cut inside the second entry")
    }

    @Test
    fun unbundle_rejectsMoreDeclaredThanStreamedEntries() {
        val zip = TwoEntryZip()
        // Leave both central records intact. ZipInputStream stops at the damaged local signature.
        zip.complete[zip.beforeSecondHeader.size] = 0
        assertRejected(zip.complete, "a ZIP declaring two entries but streaming only the first")
    }

    @Test
    fun unbundle_rejectsInconsistentCentralDirectoryOffset() {
        val bytes = zipOf("live.asc" to "replacement")
        bytes[bytes.size - 22 + 16] = 0
        assertRejected(bytes, "a central directory offset pointing at the first local header")
    }

    @Test
    fun unbundle_rejectsCorruptSecondCentralDirectoryRecord() {
        val source = File(root, "source").apply { mkdirs() }
        File(source, "live.asc").writeText("replacement")
        File(source, "new.asc").writeText("incoming")
        val bytes = DirectoryBundler.bundle(source)
        val zip = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val first = zip.getInt(bytes.size - 22 + 16)
        // The writer may add an extra field, so include all three variable lengths.
        val second = first + 46 + listOf(28, 30, 32).sumOf { zip.getShort(first + it).toInt() and 0xffff }
        assertEquals(0x02014b50, zip.getInt(second), "the fixture must locate the second central file header")
        bytes[second] = 0

        assertRejected(bytes, "a damaged second central directory signature")
    }

    @Test
    fun unbundle_rejectsZip64DirectoryOffset() {
        val bytes = zipOf("live.asc" to "replacement")
        val offset = bytes.size - 22 + 16
        bytes.fill(-1, offset, offset + 4)
        assertRejected(bytes, "a ZIP64 central directory offset marker")
    }

    @Test
    fun unbundle_acceptsArchiveComment() {
        val bytes = zipOf("new.asc" to "incoming", comment = "comment with PK\u0005\u0006 and more than 22 trailing bytes")
        DirectoryBundler.unbundle(bytes, destDir)
        assertDestination(mapOf("new.asc" to "incoming"), "a trailing ZIP comment must preserve the archive entries")
    }

    @Test
    fun unbundle_countsDirectoriesAndSkippedEntries() {
        val bytes = zipOf("work/" to "", "work/key.tmp" to "skip", "work/new.asc" to "incoming")
        DirectoryBundler.unbundle(bytes, destDir)
        assertDestination(
            mapOf("work/new.asc" to "incoming"),
            "directories and skipped files must count toward the ZIP total without installing excluded files",
        )
    }

    @Test
    fun unbundle_forcesAllContentsBeforeFirstReplacement() {
        val bytes = zipOf("live.asc" to "changed", "work/new.asc" to "incoming")
        val events = mutableListOf<String>()
        unbundleWithIo(
            bytes,
            force = { out ->
                out.fd.sync()
                events += "forced ${out.channel.size()} bytes"
            },
            replace = { source, target ->
                DurableFiles.replace(source, target)
                events += "replaced"
            },
        )
        assertEquals(
            listOf("forced 7 bytes", "forced 8 bytes", "replaced", "replaced"),
            events,
            "both complete staged files must be forced before the first replacement",
        )
        assertDestination(
            mapOf("live.asc" to "changed", "work/new.asc" to "incoming"),
            "both forced files must reach the destination",
        )
    }

    @Test
    fun unbundle_failedSecondForceLeavesDestinationUnchanged() {
        val bytes = zipOf("live.asc" to "changed", "new.asc" to "incoming")
        val failure = IOException("force failed")
        var forces = 0
        val thrown = assertFailsWith<IOException>("a failed force must abort the whole bundle") {
            unbundleWithIo(
                bytes,
                force = { out ->
                    if (++forces == 2) throw failure
                    out.fd.sync()
                },
            )
        }
        assertSame(failure, thrown, "the caller must receive the force failure")
        assertDestination(message = "even the first file must remain untouched when a later force fails")
        assertTrue(DirectoryBundler.preservedCopies(destDir).isEmpty(), "no live key may have been displaced")
        assertNoStaging()
    }

    @Test
    fun unbundle_cleansOnlyOwnStagingAndLeavesNumericAccountAlone() {
        fun plant(name: String): File = File(root, name).apply {
            mkdirs()
            File(this, "stale.asc").writeText("stale")
        }
        val legacy = plant("alice.unbundle-staging")
        val interrupted = plant(".alice.7.unbundle-staging")
        val unrelated = listOf(
            plant("alice.123.unbundle-staging"),
            plant(".alice.123.7.unbundle-staging"),
            plant("alice.unbundle-staging-123"),
            plant("alice.unbundle-staging-notes"),
            plant(".alice.123notes.unbundle-staging"),
            plant(".alice-other.123.unbundle-staging"),
        )

        DirectoryBundler.unbundle(zipOf("new.asc" to "incoming"), destDir)

        assertFalse(legacy.exists(), "the old fixed staging directory must be removed")
        assertFalse(interrupted.exists(), "an interrupted numeric staging directory must be removed")
        for (directory in unrelated) {
            assertEquals("stale", File(directory, "stale.asc").readText(), "cleanup must leave ${directory.name} intact")
        }
        assertDestination(mapOf("new.asc" to "incoming"), "leftover keys must never be promoted")
    }

    @Test
    fun unbundle_stagesInPrivateNumberedSibling() {
        var stagedName = ""
        unbundleWithIo(zipOf("new.asc" to "incoming"), force = { out ->
            val siblings = checkNotNull(root.listFiles()).filter { it.isDirectory && it != destDir }
            assertEquals(1, siblings.size, "extraction must use one fresh sibling directory")
            val staging = siblings.single()
            stagedName = staging.name
            assertTrue(File(staging, "new.asc").isFile, "the incoming key must be staged in the sibling")
            if (Files.getFileStore(staging.toPath()).supportsFileAttributeView("posix")) {
                assertEquals(
                    PosixFilePermissions.fromString("rwx------"),
                    Files.getPosixFilePermissions(staging.toPath()),
                    "only the owner may access staged key material",
                )
            }
            out.fd.sync()
        })
        assertTrue(
            stagedName.matches(Regex("""\.alice\.[0-9]+\.unbundle-staging""")),
            "the leading dot must distinguish staging from a numeric account's legacy directory",
        )
        assertNoStaging()
    }

    @Test
    fun unbundle_ignoresUndeletableStaleFile() {
        withStaleFile {
            DirectoryBundler.unbundle(zipOf("new.asc" to "incoming"), destDir)
            assertDestination(mapOf("new.asc" to "incoming"), "only the incoming key may be installed")
        }
    }

    @Test
    fun unbundle_emptyZipIgnoresUndeletableStaleFile() {
        withStaleFile {
            DirectoryBundler.unbundle(zipOf(), destDir)
            assertDestination(message = "an empty ZIP must never install stale.asc")
        }
    }

    @Test
    fun unbundle_zeroEntryZipChangesNothing() {
        DirectoryBundler.unbundle(zipOf(), destDir)
        assertDestination(message = "a valid zero-entry ZIP must leave the destination unchanged")
    }

    @Test
    fun unbundle_zeroEntryZipNeedsNoWritableParent() {
        ArtifactDirectoryLock.withLock(destDir) { }
        assertTrue(File(root, "alice.lock").isFile, "the artifact lock must exist before making its parent read-only")
        withPermissions(root, "r-x------") {
            assumeTrue("requires a parent where the current user cannot create staging", !File(root, "probe").mkdir())
            DirectoryBundler.unbundle(zipOf(), destDir)
            assertDestination(message = "a zero-entry ZIP must succeed without allocating staging")
            assertNoStaging()
        }
    }

    @Test
    fun bundle_onlyExcludedFilesProducesValidEmptyZip() {
        val source = File(root, "source").apply { mkdirs() }
        File(source, "alice.pfx").writeText("identity")
        File(source, "keyring.pmk").writeText("keyring")
        val exclusions = DirectoryBundler.syncExclusions("alice")

        val bytes = DirectoryBundler.bundle(source, exclusions)
        val archive = File(root, "bundle.zip").apply { writeBytes(bytes) }
        ZipFile(archive).use { zip ->
            assertEquals(0, zip.size(), "a source containing only excluded files must produce a zero-entry ZIP")
        }
        DirectoryBundler.unbundle(bytes, destDir, exclusions)
        assertDestination(message = "an excluded-only bundle must leave the destination unchanged")
    }

    @Test
    fun bundle_nestedEntriesRoundTrip() {
        val source = File(root, "source")
        val nested = File(source, "work/keys").apply { mkdirs() }
        File(nested, "ring.asc").writeText("nested")
        File(source, "ring.asc").writeText("top")

        DirectoryBundler.unbundle(DirectoryBundler.bundle(source), destDir)

        assertDestination(
            mapOf("work/keys/ring.asc" to "nested", "ring.asc" to "top"),
            "equal basenames at different depths must retain their paths and contents",
        )
    }

    @Test
    fun bundle_followsDirectoryLinksAndSkipsDanglingLinks() {
        assumeTrue("requires POSIX symbolic links", Files.getFileStore(root.toPath()).supportsFileAttributeView("posix"))
        val source = File(root, "source").apply { mkdirs() }
        val shared = File(root, "shared").apply { mkdirs() }
        File(shared, "ring.asc").writeText("linked")
        Files.createSymbolicLink(File(source, "work").toPath(), shared.toPath())
        Files.createSymbolicLink(File(source, "missing.asc").toPath(), File(root, "missing").toPath())

        DirectoryBundler.unbundle(DirectoryBundler.bundle(source), destDir)

        assertDestination(
            mapOf("work/ring.asc" to "linked"),
            "the walk must retain linked paths and skip missing targets",
        )
    }

    @Test
    fun bundle_reportsDirectoryLinkLoopAsIoFailure() {
        assumeTrue("requires POSIX symbolic links", Files.getFileStore(root.toPath()).supportsFileAttributeView("posix"))
        val source = File(root, "source").apply { mkdirs() }
        val loop = Files.createSymbolicLink(File(source, "loop").toPath(), source.toPath())
        try {
            assertFailsWith<IOException>("a directory loop must fail the walk with the underlying I/O error") {
                DirectoryBundler.bundle(source)
            }
        } finally {
            Files.delete(loop)
        }
    }

    @Test
    fun unbundle_skipsExcludedNamesAndInstallsRemainingEntries() {
        val bytes = zipOf(
            "alice.pfx" to "foreign",
            "work/keyring.pmk" to "foreign",
            "work/key.tmp" to "unfinished",
            "work/ring.asc" to "incoming",
        )

        DirectoryBundler.unbundle(bytes, destDir, DirectoryBundler.syncExclusions("alice"))

        assertDestination(mapOf("work/ring.asc" to "incoming"), "excluded names and temp files must be skipped")
    }

    @Test
    fun bundle_rejectsUnreadableSubdirectory() {
        val source = File(root, "source")
        val hidden = File(source, "hidden").apply { mkdirs() }
        File(hidden, "hidden.asc").writeText("hidden")
        File(source, "visible.asc").writeText("visible")
        try {
            assumeTrue(
                "requires a directory the current user cannot list (root may bypass read permissions)",
                hidden.setReadable(false, false) && hidden.listFiles() == null,
            )
            assertFails("bundle must reject an unreadable subtree instead of returning a partial ZIP") {
                DirectoryBundler.bundle(source)
            }
        } finally {
            hidden.setReadable(true)
        }
    }

    @Test
    fun bundle_rejectsListableDirectoryWithoutSearchPermission() {
        val source = File(root, "source")
        val hidden = File(source, "hidden").apply { mkdirs() }
        val key = File(hidden, "hidden.asc").apply { writeText("hidden") }
        File(source, "visible.asc").writeText("visible")
        withPermissions(hidden, "r--------") {
            assumeTrue(
                "requires a listable directory whose child attributes are inaccessible to this user",
                hidden.list()?.contains(key.name) == true && !key.isFile,
            )
            assertFailsWith<IOException>("bundle must fail when it cannot read a listed entry's attributes") {
                DirectoryBundler.bundle(source)
            }
        }
    }

    @Test
    fun bundle_rejectsAnUnreadableDirectoryWithAnExcludedName() {
        val source = File(root, "source")
        val work = File(source, "work").apply { mkdirs() }
        // The name rules exclude files, so keys below a directory with such a name still travel.
        val archive = File(work, "archive.tmp").apply { mkdirs() }
        File(archive, "ring.asc").writeText("key")

        withPermissions(work, "r--------") {
            assumeTrue("requires a directory that denies access to its entries", !archive.isDirectory)
            assertFailsWith<IOException>("a directory that may hold keys must not be skipped by its name") {
                DirectoryBundler.bundle(source)
            }
        }
    }

    @Test
    fun bundle_toleratesATempFileThatIsRenamedDuringTheWalk() {
        // Windows returns attributes with the listing, so a listed file cannot vanish before they are read.
        assumeTrue("requires POSIX directory listing", Files.getFileStore(root.toPath()).supportsFileAttributeView("posix"))
        val source = File(root, "source").apply { mkdirs() }
        val original = "visible".toByteArray()
        File(source, "visible.asc").writeBytes(original)
        val keyring = File(source, "keyring.pmk")
        val temps = List(20) { File(source, "keyring.pmk.$it.tmp").apply { writeText("ring") } }
        var published = false
        var sawVanishedTemp = false
        val writer = Executors.newSingleThreadExecutor()
        val bytes = try {
            ArtifactDirectoryLock.withLock(source) {
                DirectoryBundler.bundleLocked(source, DirectoryBundler.syncExclusions("alice")) { path, failure ->
                    // Publish after the directory listing, whichever file the walker visits first.
                    if (!published && failure == null) {
                        writer.submit {
                            temps.forEach { DurableFiles.replace(it, keyring) }
                        }.get(10, TimeUnit.SECONDS)
                        published = true
                    } else if (published && failure is NoSuchFileException && path.toFile() in temps) {
                        sawVanishedTemp = true
                    }
                }
            }
        } finally {
            writer.shutdownNow()
        }

        assertTrue(sawVanishedTemp, "the walker must encounter a listed temp that vanished after publication")
        ZipInputStream(bytes.inputStream()).use { zip ->
            assertEquals("visible.asc", zip.nextEntry?.name, "the bundle must contain visible.asc")
            assertContentEquals(original, zip.readBytes(), "visible.asc must retain its original bytes")
            assertNull(zip.nextEntry, "the bundle must contain only visible.asc")
        }
    }

    @Test
    fun unbundle_cleansUpStagingAfterSuccess() {
        DirectoryBundler.unbundle(zipOf("new.asc" to "incoming"), destDir)
        assertDestination(mapOf("new.asc" to "incoming"), "successful extraction must install the key")
        assertNoStaging()
    }

    @Test
    fun unbundle_cleansUpStagingAfterFailure() {
        val bytes = zipOf("new.asc" to "small", "large.asc" to "too large")
        assertFailsWith<DirectoryBundler.BundleTooLargeException>("exceeding the byte limit must abort extraction") {
            DirectoryBundler.unbundle(bytes, destDir, maxTotalBytes = 6)
        }
        assertNoStaging()
    }

    private fun assertRejected(bytes: ByteArray, description: String) {
        assertFailsWith<IOException>("unbundle must reject $description") {
            DirectoryBundler.unbundle(bytes, destDir)
        }
        assertDestination(message = "rejecting $description must leave every live file unchanged")
        assertNoStaging()
    }

    private fun assertDestination(added: Map<String, String> = emptyMap(), message: String) {
        val contents = destDir.walkTopDown().filter { it.isFile }.associate {
            it.relativeTo(destDir).invariantSeparatorsPath to it.readText()
        }
        assertEquals(mapOf("live.asc" to "local") + added, contents, message)
    }

    private fun unbundleWithIo(
        bytes: ByteArray,
        force: (FileOutputStream) -> Unit,
        replace: (File, File) -> Unit = DurableFiles::replace,
    ) = ArtifactDirectoryLock.withLock(destDir) {
        DirectoryBundler.unbundleLocked(bytes, destDir, emptySet(), 2, 100, force, replace)
    }

    private fun assertNoStaging() {
        val siblings = checkNotNull(root.list()).filter { it.endsWith(".unbundle-staging") }
        assertTrue(siblings.isEmpty(), "no staging sibling may survive extraction, found $siblings")
    }

    private fun withPermissions(directory: File, mode: String, block: () -> Unit) {
        val path = directory.toPath()
        assumeTrue("requires POSIX permissions", Files.getFileStore(path).supportsFileAttributeView("posix"))
        val original = Files.getPosixFilePermissions(path)
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(mode))
            block()
        } finally {
            Files.setPosixFilePermissions(path, original)
        }
    }

    private fun withStaleFile(block: () -> Unit) {
        val directory = File(root, "${destDir.name}.unbundle-staging/old").apply { mkdirs() }
        val stale = File(directory, "stale.asc").apply { writeText("stale") }
        try {
            assumeTrue(
                "requires a file the current user cannot delete (root may bypass write permissions)",
                directory.setWritable(false, false) && !stale.delete(),
            )
            block()
        } finally {
            directory.setWritable(true)
        }
    }

    private fun zipOf(vararg entries: Pair<String, String>, comment: String = ""): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            zip.setComment(comment)
            for ((name, contents) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(contents.toByteArray())
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    // Capture the actual writer boundaries, including any data descriptor after each entry.
    private class TwoEntryZip {
        val beforeSecondHeader: ByteArray
        val insideSecondEntry: ByteArray
        val beforeCentralDirectory: ByteArray
        val complete: ByteArray

        init {
            val out = ByteArrayOutputStream()
            ZipOutputStream(out).use { zip ->
                zip.putNextEntry(ZipEntry("live.asc"))
                zip.write("replacement".toByteArray())
                zip.closeEntry()
                beforeSecondHeader = out.toByteArray()

                val second = ZipEntry("new.asc")
                zip.putNextEntry(second)
                val dataStart = out.size()
                zip.write("another incoming key".toByteArray())
                zip.closeEntry()
                beforeCentralDirectory = out.toByteArray()
                insideSecondEntry = beforeCentralDirectory.copyOf(dataStart + second.compressedSize.toInt() / 2)
            }
            complete = out.toByteArray()
        }
    }
}
