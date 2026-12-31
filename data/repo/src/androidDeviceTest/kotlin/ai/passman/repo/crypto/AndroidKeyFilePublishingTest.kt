package ai.passman.repo.crypto

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import java.nio.file.Files
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AndroidKeyFilePublishingTest {

    @Test
    fun publishesOnceInAppFilesDirectory() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val directory = Files.createTempDirectory(context.filesDir.toPath(), "key-file-publishing").toFile()
        try {
            val target = File(directory, "hybrid.key")
            val bytes = byteArrayOf(1, 2, 3, 4)

            assertTrue(KeyFilePublishing.publishNew(target, bytes))
            assertContentEquals(bytes, target.readBytes())
            assertFalse(KeyFilePublishing.publishNew(target, byteArrayOf(9)))
            assertContentEquals(bytes, target.readBytes())
        } finally {
            directory.deleteRecursively()
        }
    }
}
