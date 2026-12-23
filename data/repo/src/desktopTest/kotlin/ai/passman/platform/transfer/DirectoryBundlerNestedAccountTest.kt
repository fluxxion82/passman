package ai.passman.platform.transfer

import java.io.File
import java.nio.file.Files
import java.util.zip.ZipInputStream
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse

// Open finding recorded for sync compatibility. Shipping another account's keys remains unintended.
class DirectoryBundlerNestedAccountTest {
    private val localDir = Files.createTempDirectory("bundle-nested-account").toFile()
    private val account = File(localDir, "pgp/team")
    private val keys = mapOf(
        "public.asc" to byteArrayOf(1),
        "secret.asc" to byteArrayOf(2),
        "a/public.asc" to byteArrayOf(3),
        "a/secret.asc" to byteArrayOf(4),
        "a.conflicts/public.asc" to byteArrayOf(5),
        "a.conflicts/secret.asc" to byteArrayOf(6),
    )

    @AfterTest
    fun tearDown() {
        localDir.deleteRecursively()
    }

    @Test
    fun bundle_includesNestedAccountAndConflictsWithoutLock() {
        assertBundle(keys)
    }

    @Test
    fun bundle_includesNestedAccountConflictsAndLock() {
        assertBundle(keys + ("a.lock" to byteArrayOf()))
    }

    private fun assertBundle(expected: Map<String, ByteArray>) {
        for ((path, bytes) in expected) {
            val file = File(account, path)
            Files.createDirectories(file.parentFile.toPath())
            file.writeBytes(bytes)
        }

        val entries = mutableMapOf<String, ByteArray>()
        ZipInputStream(DirectoryBundler.bundle(account).inputStream()).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                assertFalse(entry.name in entries, "${entry.name} must occur only once")
                entries[entry.name] = zip.readBytes()
            }
        }
        assertEquals(expected.keys, entries.keys, "the bundle must contain exactly the installed paths")
        for ((path, bytes) in expected) {
            assertContentEquals(bytes, entries.getValue(path), "$path must be bundled byte for byte")
        }
    }
}
