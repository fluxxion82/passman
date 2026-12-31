package ai.passman.platform.service

import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.DefaultContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpPrivateKeyExport
import ai.passman.domain.pgp.repository.PgpPreferences
import ai.passman.domain.pgp.repository.PgpRepository
import ai.passman.domain.settings.model.ClipboardExpiry
import ai.passman.domain.settings.model.ShareFileKind
import ai.passman.domain.settings.model.ShareFileRequest
import ai.passman.domain.settings.repository.ClipboardPreferences
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.models.UserEvent
import ai.passman.domain.user.persistences.InMemoryUserEventsPersistence
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.keys.model.EDDSA
import ai.passman.pgp.utils.PgpKeys
import ai.passman.platform.transfer.PgpTransferService
import ai.passman.repo.Platform
import ai.passman.repo.di.jvmRepoModule
import io.mockk.coEvery
import io.mockk.mockk
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.koin.dsl.koinApplication
import org.koin.dsl.module

@OptIn(ExperimentalCoroutinesApi::class)
class DesktopSecretExportsTest {
    private val root = Files.createTempDirectory("desktop-secret-exports").toFile().canonicalFile
    private val data = File(root, "app").apply { mkdirs() }
    private val platform = object : Platform() {
        override fun getLocalPath() = data.absolutePath
    }
    private val copy = File(data, "crypt/secret-keys/export-123/private-key-000000000000002A.asc")
    private val public = File(data, "crypt/public-keys/export-123/key.asc")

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

    private fun TestScope.settings(): DesktopSettingsService {
        val preferences = object : ClipboardPreferences {
            override suspend fun getExpiry(): ClipboardExpiry = error("unexpected clipboard access")
            override suspend fun setExpiry(expiry: ClipboardExpiry): Unit = error("unexpected clipboard access")
        }
        val clipboard = ExpiringClipboard(DesktopSystemClipboard(), preferences, backgroundScope)
        return DesktopSettingsService(clipboard, platform)
    }

    @Test
    fun saveCancellationAndFailureAllRemoveTheTemporaryPrivateKey() = runTest {
        val service = settings()
        val request = ShareFileRequest(copy.path, "Alice", ShareFileKind.PrivateKey)
        val saved = File(root, "saved.asc")
        stage(copy)
        assertTrue(service.saveFile(request) { suggested, _ ->
            assertTrue(copy.exists())
            assertEquals(File(copy.name), suggested)
            saved
        })
        assertFalse(copy.exists())
        assertEquals("protected copy", saved.readText())
        if (Files.getFileStore(saved.toPath()).supportsFileAttributeView("posix")) {
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(saved.toPath()))
        }
        stage(copy)
        saved.writeText("previous backup")
        assertTrue(service.saveFile(request, confirmReplace = { true }) { _, _ -> saved })
        assertEquals("protected copy", saved.readText())
        assertFalse(copy.exists())

        stage(copy)
        assertTrue(service.saveFile(request) { _, _ -> null })
        assertFalse(copy.exists())
        stage(copy)
        assertLocationRefused(service, request, copy)
        assertFalse(copy.exists())
        assertTrue(saved.exists())
    }

    private suspend fun assertLocationRefused(service: DesktopSettingsService, request: ShareFileRequest, target: File) {
        val suggestions = mutableListOf<File>()
        val messages = mutableListOf<String>()
        assertTrue(service.saveFile(request, reportInvalid = { messages += it }) { suggested, _ ->
            suggestions += suggested
            if (suggestions.size == 1) target else null
        })
        assertEquals(listOf(File(File(request.filePath).name), target), suggestions)
        assertEquals(
            listOf("Choose a location outside Passman's data folder to avoid overwriting app files."),
            messages,
        )
    }

    @Test
    fun saveFile_decliningReplacementKeepsThePrivateCopyForAnotherName() = runTest {
        stage(copy)
        val request = ShareFileRequest(copy.path, "Alice", ShareFileKind.PrivateKey)
        val folder = File(root, "backup").apply { mkdirs() }
        val existing = File(folder, "previous.asc").apply { writeText("original") }
        val saved = File(folder, "new.asc")
        val suggestions = mutableListOf<File>()
        val asked = mutableListOf<File>()

        assertTrue(settings().saveFile(request, confirmReplace = {
            asked += it
            false
        }) { suggested, _ ->
            assertTrue(copy.exists())
            suggestions += suggested
            if (suggestions.size == 1) existing else saved
        })

        assertEquals(listOf(File(copy.name), existing), suggestions)
        assertEquals(listOf(existing), asked)
        assertEquals("original", existing.readText())
        assertEquals("protected copy", saved.readText())
        assertFalse(copy.exists())
    }

    @Test
    fun saveFile_retriesAnInvalidLocationWithTheLastFolderAndName() = runTest {
        stage(copy)
        val request = ShareFileRequest(copy.path, "Alice", ShareFileKind.PrivateKey)
        val invalid = File(data, "collection.asc").apply { writeText("original") }
        val saved = File(root, "saved.asc")
        val suggestions = mutableListOf<File>()
        val messages = mutableListOf<String>()

        assertTrue(settings().saveFile(request, reportInvalid = { messages += it }) { suggested, _ ->
            assertTrue(copy.exists())
            suggestions += suggested
            if (suggestions.size == 1) invalid else saved
        })

        assertEquals(listOf(File(copy.name), invalid), suggestions)
        assertTrue(messages.single().contains("outside Passman's data folder"))
        assertEquals("original", invalid.readText())
        assertEquals("protected copy", saved.readText())
        assertFalse(copy.exists())
    }

    @Test
    fun saveFile_cancellingDuringReplacementIgnoresALateYesAndDiscardsThePrivateCopy() = runTest {
        stage(copy)
        val request = ShareFileRequest(copy.path, "Alice", ShareFileKind.PrivateKey)
        val existing = File(root, "backup.asc").apply { writeText("original") }
        val asking = CompletableDeferred<Unit>()
        val service = settings()
        var choices = 0
        val job = launch {
            service.saveFile(request, confirmReplace = {
                asking.complete(Unit)
                try {
                    awaitCancellation()
                } catch (_: CancellationException) {
                    true
                }
            }) { _, _ ->
                choices++
                existing
            }
        }
        asking.await()
        assertTrue(copy.exists())
        job.cancelAndJoin()

        assertEquals(1, choices)
        assertEquals("original", existing.readText())
        assertFalse(copy.exists())
    }

    @Test
    fun saveFile_asksBeforeReplacingAnExistingFileBehindAMissingParentAndDotDot() = runTest {
        stage(copy)
        val request = ShareFileRequest(copy.path, "Alice", ShareFileKind.PrivateKey)
        val existing = File(root, "key.asc").apply { writeText("previous backup") }
        val typed = File(root, "missing/../key.asc")
        assertFalse(typed.exists())
        val asked = mutableListOf<File>()
        val suggestions = mutableListOf<File>()

        assertTrue(settings().saveFile(request, confirmReplace = {
            asked += it
            false
        }) { suggested, _ ->
            assertTrue(copy.exists())
            suggestions += suggested
            if (suggestions.size == 1) typed else null
        })

        assertEquals(listOf(File(copy.name), typed), suggestions)
        assertEquals(listOf(existing), asked)
        assertEquals("previous backup", existing.readText())
        assertFalse(File(root, "missing").exists())
        assertFalse(copy.exists())
    }

    @Test
    fun saveFile_writesToTheConfirmedLinkTargetEvenIfTheLinkChanges() = runTest {
        if (!Files.getFileStore(root.toPath()).supportsFileAttributeView("posix")) return@runTest
        stage(public)
        val request = ShareFileRequest(public.path, "Alice", ShareFileKind.PublicKeyOnly)
        val existing = File(root, "key.asc").apply { writeText("original") }
        val other = File(root, "other.asc").apply { writeText("unrelated") }
        val link = Files.createSymbolicLink(File(root, "alias.asc").toPath(), existing.toPath())
        val asked = mutableListOf<File>()

        assertTrue(settings().saveFile(request, confirmReplace = { target ->
            asked += target
            Files.delete(link)
            Files.createSymbolicLink(link, other.toPath())
            true
        }) { _, _ -> link.toFile() })

        assertEquals(listOf(existing), asked)
        assertEquals(public.readText(), existing.readText())
        assertEquals("unrelated", other.readText())
        assertTrue(Files.isSymbolicLink(link))
    }

    @Test
    fun saveFile_writesANewNameWithoutAReplaceQuestion() = runTest {
        stage(public)
        val request = ShareFileRequest(public.path, "Alice", ShareFileKind.PublicKeyOnly)
        val saved = File(root, "new.asc")
        assertTrue(settings().saveFile(request, confirmReplace = { error("unexpected replacement") }) { _, _ -> saved })
        assertEquals(public.readText(), saved.readText())
    }

    @Test
    fun saveFile_checksTheResolvedDirectoryAndNeverReplacesItWithAFile() = runTest {
        stage(public)
        val request = ShareFileRequest(public.path, "Alice", ShareFileKind.PublicKeyOnly)
        val directory = File(root, "backup").apply { mkdirs() }
        val asked = mutableListOf<File>()
        val messages = mutableListOf<String>()
        var choices = 0
        val result = settings().saveFile(request, confirmReplace = {
            asked += it
            true
        }, reportInvalid = { messages += it }) { _, _ ->
            if (++choices == 1) File(root, "missing/../backup") else null
        }

        assertTrue(result)
        assertEquals(2, choices)
        assertEquals(listOf("Choose a file name instead of a folder."), messages)
        assertTrue(asked.isEmpty())
        assertTrue(directory.isDirectory)
        assertTrue(directory.listFiles()!!.isEmpty())
    }

    @Test
    fun saveFile_refusesToReplaceTheLiveCollectionWithOneExportedRing() = runTest {
        fun ring(name: String) = PgpKeys.createPgpKeyRingGenerator(
            name, EDDSA, 256, 0, "password", s2kCount = 0x60,
        ).generateSecretKeyRing()
        val selected = ring("Alice")
        val original = selected.encoded + ring("Bob").encoded
        val collection = File(data, "pgp/alice/collection.gpg")
        collection.parentFile.mkdirs()
        collection.writeBytes(original)
        val preferences = mockk<UserPreferences>()
        coEvery { preferences.getUser() } returns AppUser.LoggedIn("alice", Password("hash", "salt"))
        val app = koinApplication {
            modules(jvmRepoModule, module {
                single<Platform> { platform }
                single<UserPreferences> { preferences }
                single<CoroutinesContextFacade> { DefaultContextFacade() }
                single<PgpPreferences> { mockk() }
                single<PgpTransferService> { mockk() }
            })
        }
        try {
            val keyId = selected.publicKey.keyID
            val result = app.koin.get<PgpRepository>().getSecretKeyPath(keyId, "password")
            val path = assertIs<Outcome.Success<PgpPrivateKeyExport>>(result).value.path
            assertContentEquals(selected.encoded, PgpKeys.loadSecretKeyRing(path).encoded)
            val request = ShareFileRequest(path, "Alice", ShareFileKind.PrivateKey)
            assertEquals("private-key-%016X.asc".format(keyId), File(path).name)
            assertLocationRefused(settings(), request, collection)
            assertContentEquals(original, collection.readBytes())
            assertFalse(File(path).exists())
        } finally {
            app.close()
        }
    }

    @Test
    fun saveFile_refusesEveryKindInsideAppDataEvenThroughLinksAndMissingParents() = runTest {
        val service = settings()
        val live = File(data, "live.asc").apply { writeText("original") }
        val targets = mutableListOf(live, File(data, "new/sub/key.asc"))
        if (Files.getFileStore(data.toPath()).supportsFileAttributeView("posix")) {
            val link = Files.createSymbolicLink(File(root, "alias").toPath(), data.toPath()).toFile()
            targets += File(link, "missing/key.asc")
            targets += Files.createSymbolicLink(File(root, "linked.asc").toPath(), live.toPath()).toFile()
        }
        for (kind in ShareFileKind.entries) {
            for (target in targets) {
                stage(copy)
                val request = ShareFileRequest(copy.path, "Alice", kind)
                assertLocationRefused(service, request, target)
                assertEquals("original", live.readText())
            }
        }
        assertFalse(File(data, "new").exists())
        assertFalse(File(data, "missing").exists())
    }

    @Test
    fun saveFile_refusesTheMacDataVolumeAliasOfAnExistingAncestor() = runTest {
        val alias = File("/System/Volumes/Data${data.absolutePath}")
        if (!alias.isDirectory || !Files.isSameFile(alias.toPath(), data.toPath())) return@runTest
        stage(public)
        val request = ShareFileRequest(public.path, "Alice", ShareFileKind.PublicKeyOnly)

        assertLocationRefused(settings(), request, File(alias, "new/backup.asc"))
        assertFalse(File(data, "new").exists())
        val link = Files.createSymbolicLink(File(root, "nested").toPath(), File(alias, "crypt").toPath())
        assertLocationRefused(settings(), request, link.resolve("backup.asc").toFile())
        assertFalse(File(data, "crypt/backup.asc").exists())
    }

    @Test
    fun saveFile_usesOrdinaryCreationPermissionsOnlyForPublicKeys() = runTest {
        if (!Files.getFileStore(root.toPath()).supportsFileAttributeView("posix")) return@runTest
        val service = settings()
        val ordinary = File(root, "ordinary").apply { writeText("ordinary file") }
        val normal = Files.getPosixFilePermissions(ordinary.toPath())
        val ownerOnly = PosixFilePermissions.fromString("rw-------")
        for (kind in ShareFileKind.entries) {
            val isPublic = kind == ShareFileKind.PublicKeyOnly
            val source = if (isPublic) public else copy
            stage(source)
            val request = ShareFileRequest(source.path, "Alice", kind)
            val saved = File(root, "saved.asc")
            assertTrue(service.saveFile(request, confirmReplace = { true }) { _, _ -> saved })
            assertEquals(if (isPublic) normal else ownerOnly, Files.getPosixFilePermissions(saved.toPath()), kind.name)
        }
    }

    @Test
    fun saveFile_partialPrivateCopyLeavesTheDestinationIntactAndNoTemporaryFile() = runTest {
        stage(copy)
        val folder = File(root, "backup").apply { mkdirs() }
        val saved = File(folder, "saved.asc").apply { writeText("original") }
        val request = ShareFileRequest(copy.path, "Alice", ShareFileKind.PrivateKey)
        var staged: String? = null
        var permissions: String? = null
        val posix = Files.getFileStore(folder.toPath()).supportsFileAttributeView("posix")
        val result = settings().saveFile(request, confirmReplace = { true }, copy = { _, output ->
            output.write("partial".toByteArray())
            output.flush()
            val temp = folder.listFiles()!!.single { it != saved }
            staged = temp.readText()
            if (posix) permissions = PosixFilePermissions.toString(Files.getPosixFilePermissions(temp.toPath()))
            throw IOException("copy interrupted")
        }) { _, _ -> saved }

        assertFalse(result)
        assertEquals("partial", staged)
        if (posix) assertEquals("rw-------", permissions)
        assertEquals("original", saved.readText())
        assertEquals(listOf(saved), folder.listFiles()!!.toList())
        assertFalse(copy.exists())
    }
}
