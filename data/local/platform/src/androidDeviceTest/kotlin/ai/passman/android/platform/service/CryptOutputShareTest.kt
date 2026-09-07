package ai.passman.android.platform.service

import ai.passman.domain.app.persistence.ForegroundEventPersistence
import ai.passman.domain.base.CoroutineScopeFacade
import ai.passman.domain.settings.model.ClipboardExpiry
import ai.passman.domain.settings.model.ShareFileKind
import ai.passman.domain.settings.model.ShareFileRequest
import ai.passman.domain.settings.repository.ClipboardPreferences
import ai.passman.platform.service.ClipToken
import ai.passman.platform.service.ExpiringClipboard
import ai.passman.platform.service.SystemClipboard
import ai.passman.repo.AndroidPlatform
import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import androidx.core.content.IntentCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

private const val PAYLOAD = "decrypted-plaintext"

/**
 * The Save affordance on a crypt output, end to end: filesDir/crypt through the real
 * [AndroidSettingsService] to a content URI another process reads.
 *
 * Only a device can answer any of it. The authority is a manifest merge result, the roots come
 * from a packaged resource, and "another process" means a second uid — the shell's — actually
 * being let through by a grant.
 */
@RunWith(AndroidJUnit4::class)
class CryptOutputShareTest {

    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val cryptDir: File get() = File(AndroidPlatform(context).cryptOutputPath(""))
    private val granted = mutableListOf<Uri>()
    private lateinit var service: AndroidSettingsService
    private lateinit var output: File

    @Before
    fun setUp() {
        val application = ApplicationProvider.getApplicationContext<Application>()
        // Registered before any activity is launched, or the resume it listens for is already past.
        val activityProvider = ActivityProvider(application, ImmediateScopes(), IgnoredForegroundEvents())
        runBlocking { activityProvider.initialize() }
        service = AndroidSettingsService(activityProvider, context, unusedClipboard())
        cryptDir.mkdirs()
        output = File(cryptDir, "notes_decrypted.txt").apply { writeText(PAYLOAD) }
    }

    @After
    fun tearDown() {
        granted.forEach { context.revokeUriPermission(it, Intent.FLAG_GRANT_READ_URI_PERMISSION) }
        cryptDir.deleteRecursively()
    }

    @Test
    fun aCryptOutputIsOfferedUnderThisApplicationsOwnProviderAuthority() {
        val uri = sharedUri(output)

        assertEquals("content", uri.scheme)
        assertEquals("${context.packageName}.fileprovider", uri.authority)
    }

    @Test
    fun theChooserCarriesTheStreamTheReadFlagAndTheClipDataThatScopesIt() {
        val chooser = assertNotNull(share(output).intent)
        val target = assertNotNull(IntentCompat.getParcelableExtra(chooser, Intent.EXTRA_INTENT, Intent::class.java))
        val uri = assertNotNull(IntentCompat.getParcelableExtra(target, Intent.EXTRA_STREAM, Uri::class.java))

        assertTrue(target.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0, "no read grant on the share")
        assertEquals(uri, target.clipData?.getItemAt(0)?.uri, "the grant is not scoped to the shared file")
        assertEquals(0, target.flags and Intent.FLAG_GRANT_WRITE_URI_PERMISSION, "the share grants writes")
    }

    @Test
    fun aSeparateProcessReadsTheOutputOnlyOnceTheGrantIsMade() {
        val uri = sharedUri(output)

        val refused = shellRead(uri)
        assertEquals("", refused.out, "the shell read app-private plaintext with no grant")
        assertTrue(refused.err.isNotEmpty(), "the ungranted read reported no error")

        grantToShell(uri)
        val allowed = shellRead(uri)
        assertEquals(PAYLOAD, allowed.out, "granted read failed: ${allowed.err}")
    }

    /** file_paths.xml names three roots so that getUriForFile stays a real boundary. */
    @Test
    fun aFileOutsideTheDeclaredRootsIsNotSharedAtAll() {
        val keyring = File(context.filesDir, "keyring.pmk").apply { writeText("device key") }
        try {
            val attempt = share(keyring)

            assertFalse(attempt.shared, "the device keyring was handed to the chooser")
            assertNull(attempt.intent)
        } finally {
            keyring.delete()
        }
    }

    private data class Attempt(val shared: Boolean, val intent: Intent?)

    private fun share(file: File): Attempt =
        ActivityScenario.launch(ShareCaptureActivity::class.java).use { scenario ->
            var attempt = Attempt(false, null)
            scenario.onActivity { activity ->
                val request = ShareFileRequest(file.absolutePath, file.name, ShareFileKind.CryptOutput)
                attempt = Attempt(runBlocking { service.shareFile(request) }, activity.started)
            }
            attempt
        }

    private fun sharedUri(file: File): Uri {
        val attempt = share(file)
        assertTrue(attempt.shared, "shareFile refused ${file.absolutePath}")
        val target = assertNotNull(
            IntentCompat.getParcelableExtra(assertNotNull(attempt.intent), Intent.EXTRA_INTENT, Intent::class.java),
        )
        return assertNotNull(IntentCompat.getParcelableExtra(target, Intent.EXTRA_STREAM, Uri::class.java))
    }

    // uid 2000, and nothing about this process, is what makes the read a cross-process one.
    private fun grantToShell(uri: Uri) {
        context.grantUriPermission(SHELL_PACKAGE, uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        granted += uri
    }

    private fun shellRead(uri: Uri): ShellOutput {
        val fds = InstrumentationRegistry.getInstrumentation().uiAutomation
            .executeShellCommandRwe("content read --uri $uri")
        fds[1].close()
        return ShellOutput(fds[0].drain(), fds[2].drain())
    }

    private data class ShellOutput(val out: String, val err: String)

    private fun ParcelFileDescriptor.drain(): String =
        ParcelFileDescriptor.AutoCloseInputStream(this).use { it.readBytes().decodeToString() }

    private fun unusedClipboard() = ExpiringClipboard(
        object : SystemClipboard {
            override fun write(text: String): ClipToken = object : ClipToken {
                override fun stillOurs(): Boolean = false
            }
            override fun clear() = Unit
        },
        object : ClipboardPreferences {
            override suspend fun getExpiry() = ClipboardExpiry.Default
            override suspend fun setExpiry(expiry: ClipboardExpiry) = Unit
        },
        CoroutineScope(Dispatchers.Unconfined),
    )

    private class ImmediateScopes : CoroutineScopeFacade {
        override val globalScope = CoroutineScope(Dispatchers.Unconfined)
        override var transferScope = CoroutineScope(Dispatchers.Unconfined)
    }

    private class IgnoredForegroundEvents : ForegroundEventPersistence {
        override fun getForegroundEvent(): Flow<Boolean> = flowOf(true)
        override suspend fun update(foreground: Boolean) = Unit
    }

    private companion object {
        const val SHELL_PACKAGE = "com.android.shell"
    }
}
