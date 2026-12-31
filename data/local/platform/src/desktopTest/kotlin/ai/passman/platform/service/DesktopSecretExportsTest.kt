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
import kotlinx.coroutines.ExperimentalCoroutinesApi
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
        assertTrue(service.saveFile(request) { name, _ ->
            assertTrue(copy.exists())
            assertEquals(copy.name, name)
            saved
        })
        assertFalse(copy.exists())
        assertEquals("protected copy", saved.readText())
        if (Files.getFileStore(saved.toPath()).supportsFileAttributeView("posix")) {
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(saved.toPath()))
        }
        stage(copy)
        saved.writeText("previous backup")
        assertTrue(service.saveFile(request) { _, _ -> saved })
        assertEquals("protected copy", saved.readText())
        assertFalse(copy.exists())

        stage(copy)
        assertTrue(service.saveFile(request) { _, _ -> null })
        assertFalse(copy.exists())
        stage(copy)
        assertFalse(service.saveFile(request) { _, _ -> copy })
        assertFalse(copy.exists())
        assertTrue(saved.exists())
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
            assertFalse(settings().saveFile(request) { name, _ ->
                assertEquals("private-key-%016X.asc".format(keyId), name)
                collection
            })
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
                assertFalse(service.saveFile(request) { _, _ -> target }, "$kind to $target")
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

        assertFalse(settings().saveFile(request) { _, _ -> File(alias, "new/backup.asc") })
        assertFalse(File(data, "new").exists())
        val link = Files.createSymbolicLink(File(root, "nested").toPath(), File(alias, "crypt").toPath())
        assertFalse(settings().saveFile(request) { _, _ -> link.resolve("backup.asc").toFile() })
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
            assertTrue(service.saveFile(request) { _, _ -> saved })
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
        val result = settings().saveFile(request, copy = { _, output ->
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
