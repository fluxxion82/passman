package ai.passman.repo.repositories

import ai.passman.domain.base.DefaultContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.repository.PgpPreferences
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.keys.model.EDDSA
import ai.passman.pgp.service.PgpClient
import ai.passman.pgp.utils.PgpKeys
import ai.passman.pgp.utils.inspectKeyFileForDeletion
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.platform.transfer.PgpTransferService
import ai.passman.repo.Platform
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.zip.ZipInputStream
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import org.junit.Assume.assumeTrue

class LocalPgpRepositoryNestedDeletionTest {
    private val localDir = Files.createTempDirectory("pgp-nested-deletion").toRealPath().toFile()
    private val account = File(localDir, "pgp/team")
    private val generator = keyGenerator("Test <test@example.com>")
    private val publicRing = generator.generatePublicKeyRing()
    private val keyId = publicRing.publicKey.keyID
    private val secretBytes = generator.generateSecretKeyRing().encoded
    private val publicFile = "public.asc" to publicRing.encoded
    private val secretFile = "secret.asc" to secretBytes
    private val nestedSecret = "work/keys/secret.asc"
    private val attempts = mutableListOf<File>()
    private lateinit var installed: Map<String, ByteArray>
    private lateinit var repository: LocalPgpRepository

    @OptIn(ExperimentalPathApi::class)
    @AfterTest
    fun tearDown() {
        localDir.toPath().deleteRecursively()
    }

    @Test
    fun pullPgpKeys_installsNestedSecretWithoutListingIt() = runBlocking {
        pull(nestedSecret to secretBytes)

        val primary = inspectKeyFileForDeletion(File(account, nestedSecret).readBytes()).primaries.single()
        assertEquals(keyId, primary.keyId, "the pulled ring must belong to the selected key")
        assertTrue(primary.secret, "the nested file must contain the secret ring")
        assertTrue(repository.getKeys().isEmpty(), "a nested ring alone must stay out of the key list")
    }

    @Test
    fun deletePgpKey_removesAllCopiesFromDiskAndSync() = runBlocking {
        val other = keyGenerator("Other <other@example.com>").generatePublicKeyRing().encoded
        val unrelated = "work/keys/other.asc"
        pull(
            publicFile, secretFile,
            "work/keys/public.asc" to publicRing.encoded,
            nestedSecret to secretBytes,
            unrelated to other,
        )
        val listed = repository.getKeys().single()
        assertEquals(keyId, listed.publicKey.keyId, "the pair at the top level must be listed")
        assertNotNull(listed.secretKey, "the selected key must have a visible secret")

        assertIs<Outcome.Success<Unit>>(repository.deletePgpKey(listed.publicKey.keyId))

        assertUnchanged(File(account, unrelated), other)
        val remaining = account.walkTopDown().onFail { _, error -> throw error }
            .filter { it.isFile && containsPrimary(it.readBytes()) }
            .map { it.relativeTo(account).invariantSeparatorsPath }.toList()
        val shipped = mutableListOf<String>()
        ZipInputStream(DirectoryBundler.bundle(account).inputStream()).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                if (containsPrimary(zip.readBytes())) shipped += entry.name
            }
        }
        assertTrue(
            remaining.isEmpty() && shipped.isEmpty(),
            "successful deletion must leave no copies on disk ($remaining) or in the next bundle ($shipped)",
        )
    }

    @Test
    fun deletePgpKey_refusesAnUnlistedSecret() = runBlocking {
        pull(publicFile, nestedSecret to secretBytes)
        val listed = repository.getKeys().single()
        assertNull(listed.secretKey, "the user must see only the certificate")

        assertRefused(repository.deletePgpKey(listed.publicKey.keyId), nestedSecret)
    }

    @Test
    fun deletePgpKey_refusesASharedNestedFile() = runBlocking {
        val other = keyGenerator("Other <other@example.com>").generatePublicKeyRing().encoded
        val shared = "work/keys/collection.pgp"
        pull(publicFile, secretFile, shared to (other + publicRing.encoded))

        assertRefused(repository.deletePgpKey(keyId), shared)
    }

    @Test
    fun deletePgpKey_ignoresASelfReferentialTopLevelLink() = runBlocking {
        pull(publicFile, secretFile)
        val root = account.toPath()
        assumeTrue("requires POSIX symbolic links", Files.getFileStore(root).supportsFileAttributeView("posix"))
        val link = root.resolve("loop.asc")
        Files.createSymbolicLink(link, link.fileName)
        val listed = repository.getKeys().single()
        assertNotNull(listed.secretKey, "the pair must still be visible beside the link")

        assertIs<Outcome.Success<Unit>>(repository.deletePgpKey(listed.publicKey.keyId))

        assertFalse(File(account, publicFile.first).exists(), "the certificate must be deleted")
        assertFalse(File(account, secretFile.first).exists(), "the secret ring must be deleted")
        assertTrue(Files.isSymbolicLink(link), "the unrelated link must remain intact")
    }

    @Test
    fun deletePgpKey_refusesALinkOutsideTheAccount() = runBlocking {
        pull(publicFile, secretFile, nestedSecret to secretBytes)
        val keys = File(account, "work/keys").toPath()
        assumeTrue("requires POSIX symbolic links", Files.getFileStore(keys).supportsFileAttributeView("posix"))
        val outside = Files.move(keys, File(localDir, "outside").toPath())
        Files.createSymbolicLink(keys, outside)

        assertRefused(repository.deletePgpKey(keyId))
        assertTrue(Files.isSymbolicLink(keys), "the directory link must remain intact")
        assertUnchanged(outside.resolve("secret.asc").toFile(), secretBytes)
    }

    @Test
    fun deletePgpKey_refusesAnUnlistableDirectory() = runBlocking {
        pull(publicFile, secretFile, nestedSecret to secretBytes)
        val keys = File(account, "work/keys").toPath()
        assumeTrue("requires POSIX permissions", Files.getFileStore(keys).supportsFileAttributeView("posix"))
        val original = Files.getPosixFilePermissions(keys)
        val result = try {
            Files.setPosixFilePermissions(keys, PosixFilePermissions.fromString("--x------"))
            assumeTrue("requires a user who cannot list the directory", keys.toFile().listFiles() == null)
            repository.deletePgpKey(keyId)
        } finally {
            Files.setPosixFilePermissions(keys, original)
        }

        assertRefused(result)
    }

    @Test
    fun deletePgpKey_keepsTheVisiblePairWhenANestedDeleteFails() = runBlocking {
        val copy = "work/keys/public.asc"
        pull(publicFile, secretFile, copy to publicRing.encoded) { file ->
            if (file == File(account, copy)) throw IOException("nested delete failed")
            Files.delete(file.toPath())
        }

        val error = assertIs<Outcome.Error>(repository.deletePgpKey(keyId), "the nested failure must be reported")

        assertEquals(PgpFailure.DeleteKeyPairFailure, error.cause, "nothing should have been deleted")
        assertNamesPath(error, copy)
        assertEquals(listOf(File(account, copy)), attempts, "the nested copy must be tried before either visible file")
        assertInstalledFilesUnchanged()
        val listed = repository.getKeys().single()
        assertEquals(keyId, listed.publicKey.keyId, "the same key must remain available for retry")
        assertEquals(keyId, listed.secretKey?.keyId, "the retry must still show the secret")
    }

    @Test
    fun deletePgpKey_rescansForNewNestedCopies() = runBlocking {
        val incoming = bundle(nestedSecret to secretBytes)
        pull(secretFile) { file ->
            Files.delete(file.toPath())
            DirectoryBundler.unbundle(incoming, account)
        }

        val result = repository.deletePgpKey(keyId)

        assertFalse(File(account, secretFile.first).exists(), "the original ring must have been deleted")
        assertUnchanged(File(account, nestedSecret), secretBytes)
        val error = assertIs<Outcome.Error>(result, "a new nested copy must prevent a success report")
        assertEquals(PgpFailure.PartialKeyDeletion, error.cause, "the rescan must report the surviving copy")
        assertNamesPath(error, nestedSecret)
    }

    @Test
    fun deletePgpKey_refusesANestedOnlyKey() = runBlocking {
        pull(nestedSecret to secretBytes)
        assertTrue(repository.getKeys().isEmpty(), "the key must be absent from the list")

        assertRefused(repository.deletePgpKey(keyId))
    }

    @Test
    fun deletePgpKey_reportsKeyNotFoundForANestedOnlyCertificate() = runBlocking {
        pull("work/keys/public.asc" to publicRing.encoded)
        assertTrue(repository.getKeys().isEmpty(), "the nested certificate must stay out of the list")

        assertRefused(repository.deletePgpKey(keyId), reason = "key not found")
    }

    @Test
    fun deletePgpKey_ignoresNestedTempFiles() = runBlocking {
        pull(publicFile, nestedSecret to secretBytes)
        // Sync excludes staging names, so give the installed copy its temporary name locally.
        val temp = File(account, "$nestedSecret.tmp")
        Files.move(File(account, nestedSecret).toPath(), temp.toPath())

        assertIs<Outcome.Success<Unit>>(repository.deletePgpKey(keyId), "a staging file must not block deletion")

        assertFalse(File(account, publicFile.first).exists(), "the visible certificate must be deleted")
        assertUnchanged(temp, secretBytes)
    }

    @Test
    fun deletePgpKey_refusesAnotherAccountsDirectory() = runBlocking {
        pull(publicFile, secretFile, "a.lock" to byteArrayOf(), "a/secret.asc" to secretBytes)

        assertRefused(repository.deletePgpKey(keyId))
    }

    @Test
    fun deletePgpKey_refusesAnotherAccountsConflicts() = runBlocking {
        pull(publicFile, secretFile, "a.lock" to byteArrayOf(), "a.conflicts/secret.asc" to secretBytes)

        assertRefused(repository.deletePgpKey(keyId))
    }

    @Test
    fun deletePgpKey_refusesAnAccountNamedWithTheConflictsSuffix() = runBlocking {
        pull(publicFile, secretFile, "a.conflicts.lock" to byteArrayOf(), "a.conflicts/secret.asc" to secretBytes)
        assertFalse(File(account, "a.lock").exists(), "only the literal account name must have a lock")

        assertRefused(repository.deletePgpKey(keyId))
    }

    private fun containsPrimary(bytes: ByteArray) =
        inspectKeyFileForDeletion(bytes).primaries.any { it.keyId == keyId }

    private fun assertRefused(result: Outcome<Unit>, path: String? = null, reason: String? = null) {
        val error = assertIs<Outcome.Error>(result, "deletion must be refused before touching any file")
        assertEquals(PgpFailure.DeleteKeyPairFailure, error.cause, "the inventory must prevent deletion")
        assertTrue(attempts.isEmpty(), "no delete may be attempted on refusal")
        assertInstalledFilesUnchanged()
        if (path != null) assertNamesPath(error, path)
        if (reason != null) assertTrue(reason in error.message, "the refusal must say '$reason'")
    }

    private fun assertNamesPath(error: Outcome.Error, path: String) {
        assertTrue(path in error.message, "the message must name $path relative to the account")
        assertFalse("/$path" in error.message, "the path must start at the account directory")
        assertFalse(account.absolutePath in error.message, "the message must not disclose the account directory")
    }

    private fun assertInstalledFilesUnchanged() {
        for ((path, bytes) in installed) assertUnchanged(File(account, path), bytes)
    }

    private fun assertUnchanged(file: File, bytes: ByteArray) {
        assertTrue(file.isFile, "${file.name} must be present")
        assertContentEquals(bytes, file.readBytes(), "${file.name} must remain byte-for-byte unchanged")
    }

    private fun keyGenerator(userId: String) = PgpKeys.createPgpKeyRingGenerator(
        userId = userId,
        algorithm = EDDSA,
        length = 256,
        expirationInSeconds = 0,
        password = "test-password",
        s2kCount = 0x60,
    )

    private fun bundle(vararg files: Pair<String, ByteArray>): ByteArray {
        val source = Files.createTempDirectory(localDir.toPath(), "source").toFile()
        for ((path, bytes) in files) {
            val file = File(source, path)
            Files.createDirectories(file.parentFile.toPath())
            file.writeBytes(bytes)
        }
        return DirectoryBundler.bundle(source)
    }

    private suspend fun pull(
        vararg files: Pair<String, ByteArray>,
        deleteFile: (File) -> Unit = { Files.delete(it.toPath()) },
    ) {
        installed = files.toMap()
        repository = LocalPgpRepository(
            platform = object : Platform() {
                override fun getLocalPath() = localDir.absolutePath
            },
            coroutinesContextFacade = DefaultContextFacade(),
            pgpClient = PgpClient(),
            userPreferences = FakePreferences,
            pgpTransferService = FakeTransferService(bundle(*files)),
            pgpPreferences = FakePgpPreferences,
            deleteFile = { file ->
                attempts += file
                deleteFile(file)
            },
        )
        assertIs<Outcome.Success<Unit>>(repository.pullPgpKeys(TrustedDevice("peer", "AA:BB", "127.0.0.1")))
        assertInstalledFilesUnchanged()
    }

    private class FakeTransferService(private val bundle: ByteArray) : PgpTransferService {
        override suspend fun pullPgpBundle(device: TrustedDevice, port: Int) = Outcome.Success(bundle)
        override suspend fun transferPgpBundle(
            decryptedBundleBytes: ByteArray,
            fileName: String,
            device: TrustedDevice,
            port: Int,
        ): Outcome<Unit> = error("unexpected push")
    }

    private object FakePreferences : UserPreferences {
        override suspend fun getUser() = AppUser.LoggedIn("team", Password("password", "salt"))
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId() = "pgp-nested-deletion-test"
        override suspend fun clear() = Unit
    }

    private object FakePgpPreferences : PgpPreferences {
        override suspend fun getPgpKeyList() = emptyList<PgpKey>()
        override suspend fun addPgpKey(pgpKey: PgpKey) = Unit
        override suspend fun addPgpKeys(pgpKeys: List<PgpKey>) = Unit
        override suspend fun getPreferredSigningKeyFingerprint(userName: String): String? = null
        override suspend fun setPreferredSigningKeyFingerprint(userName: String, fingerprint: String) = Unit
        override suspend fun isDeveloperKeyImported(userName: String) = true
        override suspend fun setDeveloperKeyImported(userName: String) = Unit
    }
}
