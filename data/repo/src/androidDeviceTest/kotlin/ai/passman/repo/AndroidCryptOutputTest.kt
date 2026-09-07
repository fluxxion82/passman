package ai.passman.repo

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

// FileUtilsTest covers the naming rules on a temp dir; what needs a device is filesDir itself.
@RunWith(AndroidJUnit4::class)
class AndroidCryptOutputTest {

    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private lateinit var platform: Platform
    private lateinit var cryptDir: File
    private lateinit var source: File

    @Before
    fun setUp() {
        platform = AndroidPlatform(context)
        cryptDir = File(platform.cryptOutputPath(""))
        clearCryptOutputs(platform)
        listOf("pgp", "keystore").forEach { File(context.filesDir, it).deleteRecursively() }
        source = File(context.filesDir, "notes.txt").apply { writeText("ciphertext") }
    }

    @After
    fun tearDown() {
        clearCryptOutputs(platform)
        listOf("pgp", "keystore").forEach { File(context.filesDir, it).deleteRecursively() }
        source.delete()
    }

    @Test
    fun theOutputRootIsASiblingOfTheDirectoriesThatSyncToPeers() {
        val bundled = listOf("pgp", "keystore").map { File(context.filesDir, it).apply { File(this, "alice").mkdirs() } }

        val target = newOutputFile(source.absolutePath, cryptDir, "decrypted")
        target.writeText("plaintext")

        assertEquals(context.filesDir.canonicalFile, cryptDir.canonicalFile.parentFile)
        assertEquals("crypt", cryptDir.name)
        // DirectoryBundler ships pgp/ and keystore/ whole, so a decrypt landing under either syncs.
        bundled.forEach { dir ->
            assertFalse(target.canonicalPath.startsWith(dir.canonicalPath + File.separator), "$target is inside $dir")
            assertEquals(emptyList(), dir.walkTopDown().filter { it.isFile }.map { it.name }.toList())
        }
    }

    @Test
    fun theOutputDirectoryIsCreatedOnDemandAndIsWritable() {
        assertFalse(cryptDir.exists(), "precondition: the sweep removed it")

        val target = newOutputFile(source.absolutePath, cryptDir, "decrypted")
        target.writeText("plaintext")

        assertTrue(cryptDir.isDirectory)
        assertTrue(cryptDir.canWrite())
        assertEquals("plaintext", target.readText())
    }

    @Test
    fun aSecondDecryptStepsTheNameInsteadOfTruncatingTheFirst() {
        val first = newOutputFile(source.absolutePath, cryptDir, "decrypted").apply { writeText("first") }
        val second = newOutputFile(source.absolutePath, cryptDir, "decrypted").apply { writeText("second") }
        val third = newOutputFile(source.absolutePath, cryptDir, "decrypted").apply { writeText("third") }

        assertEquals(
            listOf("notes_decrypted-1.txt", "notes_decrypted-2.txt", "notes_decrypted.txt"),
            cryptDir.listFiles().orEmpty().map { it.name }.sorted(),
        )
        assertEquals(listOf("first", "second", "third"), listOf(first, second, third).map { it.readText() })
    }

    @Test
    fun aFailedDecryptLeavesNoZeroByteFileBehind() {
        val outcome = withOutputFile(source.absolutePath, cryptDir, "decrypted") {
            assertTrue(it.isFile, "the operation is handed a file that exists")
            Outcome.Error("wrong key", PgpFailure.DecryptFailure)
        }

        assertIs<Outcome.Error>(outcome)
        assertEquals(emptyList(), cryptDir.listFiles().orEmpty().map { it.name })
    }

    @Test
    fun theSweepClearsNestedOutputsAndToleratesAnAbsentRoot() {
        newOutputFile(source.absolutePath, cryptDir, "decrypted").writeText("plaintext")
        File(cryptDir, "nested/deeper").mkdirs()
        File(cryptDir, "nested/deeper/leftover.txt").writeText("plaintext")

        clearCryptOutputs(platform)
        assertFalse(cryptDir.exists(), "decrypted plaintext survived the sweep")

        clearCryptOutputs(platform)
        assertFalse(cryptDir.exists())
    }
}
