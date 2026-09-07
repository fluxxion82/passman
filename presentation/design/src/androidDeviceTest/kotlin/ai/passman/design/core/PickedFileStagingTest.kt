package ai.passman.design.core

import android.content.Context
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

// PickedFileNameTest covers the sanitiser; only a device supplies a lying ContentProvider.
@RunWith(AndroidJUnit4::class)
class PickedFileStagingTest {

    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val stagingRoot: File get() = File(context.cacheDir, PICKED_FILES_DIR)

    @Before
    @After
    fun sweep() {
        clearStagedPicks(context)
    }

    @Test
    fun aDisplayNameThatIsAPathStaysInsideTheStagingDirectory() {
        val file = staged(named("../../files/keyring.pmk"))

        assertEquals("keyring.pmk", file.name)
        assertContained(file)
        assertEquals(StubDocumentProvider.PAYLOAD_TEXT, file.readText())
        // keyring.pmk and the vault live in filesDir; the traversal aimed at exactly that.
        assertFalse(File(context.filesDir, "keyring.pmk").exists(), "staging escaped into filesDir")
        assertFalse(File(context.cacheDir, "files").exists(), "staging escaped its root")
    }

    @Test
    fun aCursorWithoutTheDisplayNameColumnFallsBackInsteadOfThrowing() {
        assertEquals("picked", staged(uri(StubDocumentProvider.NO_NAME_COLUMN)).name)
        assertEquals("picked", staged(uri(StubDocumentProvider.NO_CURSOR)).name)
    }

    @Test
    fun namesTheFilesystemWouldRejectAreStagedAnyway() {
        val hostile = listOf("", "   ", "...", "中".repeat(400) + ".asc", "🔐ring.asc")

        hostile.forEach { name ->
            val file = staged(named(name))

            assertContained(file)
            assertTrue(file.name.toByteArray().size <= 255, "name too long for ext4: ${file.name}")
            assertEquals(StubDocumentProvider.PAYLOAD_TEXT, file.readText(), "input: $name")
        }
    }

    /** The cap has to fire mid-copy: a provider that never stops has no "after". */
    @Test
    fun anEndlessStreamIsRefusedForItsSizeNotItsDuration() {
        val started = System.nanoTime()
        val result = runBlocking { stagePickedDocument(context, uri(StubDocumentProvider.ENDLESS)) }
        val elapsedMs = (System.nanoTime() - started) / 1_000_000

        assertContains(assertIs<PickResult.Failed>(result).message, "64 MB")
        assertTrue(elapsedMs < 60_000, "the 2 minute staging timeout beat the size cap: ${elapsedMs}ms")
        assertNothingStaged()
    }

    @Test
    fun aProviderThatCannotOpenAStreamHandsBackNoPath() {
        val uri = uri(StubDocumentProvider.NO_STREAM)
        assertNull(context.contentResolver.openInputStream(uri), "precondition: the stream is null")

        assertIs<PickResult.Failed>(runBlocking { stagePickedDocument(context, uri) })
        assertNothingStaged()
    }

    /** The device-gate row: log out during a large pick, find no plaintext behind. */
    @Test
    fun aSweepMidCopyDiscardsTheStagedPlaintext() = runBlocking {
        val staging = async(Dispatchers.IO) { stagePickedDocument(context, named("secret.txt", StubDocumentProvider.SLOW)) }
        awaitStagingDirectory()

        clearStagedPicks(context)

        assertIs<PickResult.Failed>(staging.await())
        assertNothingStaged()
    }

    @Test
    fun theSweepClearsNestedStagingAndToleratesAnAbsentRoot() {
        val plaintext = File(stagingRoot, "pick-1/deeper/secret.txt").apply { parentFile!!.mkdirs() }
        plaintext.writeText("decrypted")

        clearStagedPicks(context)
        assertFalse(stagingRoot.exists(), "the staging root survived the sweep")

        clearStagedPicks(context)
        assertFalse(stagingRoot.exists())
    }

    private fun staged(uri: Uri): File =
        assertIs<PickResult.Staged>(runBlocking { stagePickedDocument(context, uri) }).file

    private fun named(displayName: String, mode: String = StubDocumentProvider.NAMED): Uri =
        uri(mode).buildUpon().appendQueryParameter(StubDocumentProvider.NAME_PARAM, displayName).build()

    private fun uri(mode: String): Uri =
        Uri.parse("content://${context.packageName}.stubdocs/$mode")

    private fun assertContained(file: File) {
        val root = stagingRoot.canonicalPath + File.separator
        assertTrue(file.canonicalPath.startsWith(root), "${file.canonicalPath} is outside $root")
    }

    private fun assertNothingStaged() {
        assertEquals(emptyList(), stagingRoot.walkTopDown().filter { it.isFile }.map { it.name }.toList())
    }

    private fun awaitStagingDirectory() {
        val deadline = System.currentTimeMillis() + 10_000
        while (System.currentTimeMillis() < deadline) {
            if (stagingRoot.walkTopDown().any { it.isFile }) return
            Thread.sleep(20)
        }
        throw AssertionError("the copy never created a staged file")
    }
}
