package ai.passman.platform.service

import ai.passman.domain.base.DefaultContextFacade
import ai.passman.domain.settings.model.ClipboardExpiry
import ai.passman.domain.settings.model.ShareFileKind
import ai.passman.domain.settings.model.ShareFileRequest
import ai.passman.domain.settings.repository.ClipboardPreferences
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.UserEvent
import ai.passman.domain.user.persistences.InMemoryUserEventsPersistence
import ai.passman.repo.Platform
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class DesktopSecretExportsTest {
    private val root = Files.createTempDirectory("desktop-secret-exports").toFile().canonicalFile
    private val platform = object : Platform() {
        override fun getLocalPath() = root.absolutePath
    }
    private val copy = File(root, "crypt/secret-keys/export-123/key.asc")
    private val public = File(root, "crypt/public-keys/export-123/key.asc")

    @AfterTest
    fun tearDown() {
        root.deleteRecursively()
    }

    private fun stage(file: File) {
        file.parentFile.mkdirs()
        file.writeText("protected copy")
    }

    @Test
    fun startupAndAnonymousLoginEventsClearOnlyPrivateCopies() = runTest {
        stage(copy)
        stage(public)
        val events = InMemoryUserEventsPersistence(DefaultContextFacade())
        DesktopSecretExportCleanup(platform, events, backgroundScope).initialize()
        assertFalse(copy.exists())
        assertTrue(public.exists())

        stage(copy)
        events.update(UserEvent.LoginChanged(AppUser.Anonymous))
        runCurrent()
        assertFalse(copy.exists())
        assertTrue(public.exists())
    }

    @Test
    fun saveCancellationAndFailureAllRemoveTheTemporaryPrivateKey() = runTest {
        val preferences = object : ClipboardPreferences {
            override suspend fun getExpiry(): ClipboardExpiry = error("unexpected clipboard access")
            override suspend fun setExpiry(expiry: ClipboardExpiry): Unit = error("unexpected clipboard access")
        }
        val clipboard = ExpiringClipboard(DesktopSystemClipboard(), preferences, backgroundScope)
        val service = DesktopSettingsService(clipboard, platform)
        val request = ShareFileRequest(copy.path, "Alice", ShareFileKind.PrivateKey)
        val saved = File(root, "saved.asc")
        stage(copy)
        assertTrue(service.saveFile(request) { name, _ ->
            assertTrue(copy.exists())
            assertEquals(copy.name, name)
            saved
        })
        assertFalse(copy.exists())
        assertEquals("protected copy", saved.readText())

        stage(copy)
        assertTrue(service.saveFile(request) { _, _ -> null })
        assertFalse(copy.exists())
        stage(copy)
        assertFalse(service.saveFile(request) { _, _ -> copy })
        assertFalse(copy.exists())
        assertTrue(saved.exists())
    }
}
