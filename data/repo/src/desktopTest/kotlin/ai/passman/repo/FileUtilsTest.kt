package ai.passman.repo

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class FileUtilsTest {
    private lateinit var root: File
    private lateinit var output: File

    @BeforeTest
    fun setUp() {
        root = Files.createTempDirectory("file-utils-test").toFile()
        output = File(root, "out")
    }

    @AfterTest
    fun tearDown() {
        root.deleteRecursively()
    }

    @Test
    fun writesIntoTheDirectoryItWasGivenNotTheSourcesParent() {
        val source = File(root, "notes.txt").apply { writeText("x") }

        val target = newOutputFile(source.absolutePath, output, "encrypted")

        assertEquals(output.canonicalFile, target.canonicalFile.parentFile)
        assertEquals("notes_encrypted.txt", target.name)
        assertTrue(target.isFile, "the output file is created up front")
    }

    @Test
    fun aSourceWithNoExtensionKeepsNone() {
        val source = File(root, "notes").apply { writeText("x") }

        assertEquals("notes_signed", newOutputFile(source.absolutePath, output, "signed").name)
    }

    @Test
    fun aMissingSourceIsRefused() {
        assertFailsWith<IllegalArgumentException> {
            newOutputFile(File(root, "gone.txt").absolutePath, output, "encrypted")
        }
    }

    @Test
    fun anExistingOutputIsNeverTruncated() {
        val source = File(root, "report.txt").apply { writeText("x") }
        val existing = File(output.apply { mkdirs() }, "report_encrypted.txt").apply { writeText("earlier result") }

        val target = newOutputFile(source.absolutePath, output, "encrypted")

        assertNotEquals(existing.canonicalFile, target.canonicalFile)
        assertEquals("earlier result", existing.readText())
    }

    @Test
    fun twoSourcesWithTheSameNameDoNotCollideInOneOutputDirectory() {
        val first = File(root, "a").apply { mkdirs() }.let { File(it, "notes.txt").apply { writeText("1") } }
        val second = File(root, "b").apply { mkdirs() }.let { File(it, "notes.txt").apply { writeText("2") } }

        val firstTarget = newOutputFile(first.absolutePath, output, "encrypted")
        val secondTarget = newOutputFile(second.absolutePath, output, "encrypted")

        assertNotEquals(firstTarget.canonicalFile, secondTarget.canonicalFile)
    }

    @Test
    fun aFailedOperationLeavesNoPlaceholder() {
        val source = File(root, "notes.txt").apply { writeText("x") }

        val outcome = withOutputFile(source.absolutePath, output, "decrypted") {
            assertTrue(it.isFile, "the operation is handed a file that exists")
            Outcome.Error("wrong key", PgpFailure.DecryptFailure)
        }

        assertIs<Outcome.Error>(outcome)
        assertEquals(emptyList(), output.listFiles().orEmpty().map { it.name })
    }

    @Test
    fun aThrowingOperationLeavesNoPlaceholder() {
        val source = File(root, "notes.txt").apply { writeText("x") }

        assertFailsWith<IllegalStateException> {
            withOutputFile<String>(source.absolutePath, output, "decrypted") { error("boom") }
        }

        assertEquals(emptyList(), output.listFiles().orEmpty().map { it.name })
    }

    @Test
    fun repeatedFailuresDoNotBurnTheOutputName() {
        val source = File(root, "notes.txt").apply { writeText("x") }
        repeat(3) {
            withOutputFile(source.absolutePath, output, "decrypted") {
                Outcome.Error("wrong key", PgpFailure.DecryptFailure)
            }
        }

        val target = withOutputFile(source.absolutePath, output, "decrypted") { Outcome.Success(it.name) }

        assertEquals("notes_decrypted.txt", assertIs<Outcome.Success<String>>(target).value)
    }

    @Test
    fun clearCryptOutputsDeletesEveryResult() {
        val local = File(root, "local").apply { mkdirs() }
        val platform = object : Platform() {
            override fun getLocalPath(): String = local.absolutePath
        }
        val source = File(root, "notes.txt").apply { writeText("x") }
        val produced = newOutputFile(source.absolutePath, File(platform.cryptOutputPath(source.absolutePath)), "decrypted")
        assertTrue(produced.isFile)

        clearCryptOutputs(platform)

        assertFalse(produced.exists(), "a decrypted plaintext survived the sweep")
        assertFalse(File(local, Platform.CRYPT_OUTPUT_DIR).exists())
    }
}
