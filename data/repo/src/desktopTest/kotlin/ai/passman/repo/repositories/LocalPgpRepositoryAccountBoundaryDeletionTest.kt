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
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.platform.transfer.PgpTransferService
import ai.passman.repo.Platform
import java.io.File
import java.io.IOException
import java.nio.file.Files
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import org.junit.Assume.assumeTrue

class LocalPgpRepositoryAccountBoundaryDeletionTest {
    private val localDir = Files.createTempDirectory("pgp-account-boundary").toRealPath().toFile()
    private val generator = keyGenerator("Test <test@example.com>")
    private val publicRing = generator.generatePublicKeyRing()
    private val publicBytes = publicRing.encoded
    private val secretBytes = generator.generateSecretKeyRing().encoded
    private val team = pair("team")
    private val nested = pair("team/a")

    @OptIn(ExperimentalPathApi::class)
    @AfterTest
    fun tearDown() {
        localDir.toPath().deleteRecursively()
    }

    @Test
    fun deletePgpKey_skipsKnownAccountWithoutLock() = runBlocking {
        assertDeletes(team, kept = nested)
    }

    @Test
    fun deletePgpKey_skipsKnownConflictsWithoutLock() = runBlocking {
        assertDeletes(team, kept = pair("team/a.conflicts"))
    }

    @Test
    fun deletePgpKey_skipsKnownAccountWithLock() = runBlocking {
        assertDeletes(team, kept = nested + ("pgp/team/a.lock" to byteArrayOf()))
    }

    @Test
    fun deletePgpKey_ignoresAnotherAccountsSecret() = runBlocking {
        assertDeletes(
            mapOf("pgp/team/public.asc" to publicBytes),
            kept = mapOf("pgp/team/a/secret.asc" to secretBytes),
        )
    }

    @Test
    fun deletePgpKey_ignoresAnotherAccountsSharedFile() = runBlocking {
        val other = keyGenerator("Other <other@example.com>").generatePublicKeyRing().encoded
        assertDeletes(team, kept = mapOf("pgp/team/a/collection.pgp" to (other + publicBytes)))
    }

    @Test
    fun deletePgpKey_deletesCopiesAboveKnownAccount() = runBlocking {
        assertDeletes(
            team + pair("team/x"),
            kept = pair("team/x/b"),
            known = listOf("team", "team/x/b"),
        )
    }

    @Test
    fun deletePgpKey_deletesNestedAccountsOwnCopies() = runBlocking {
        assertDeletes(nested + pair("team/a/work/keys"), kept = team, userName = "team/a")
    }

    @Test
    fun deletePgpKey_refusesUnknownAccountWithDeviceIdentity() = runBlocking {
        val identities = listOf(
            DirectoryBundler.KEYRING_FILE_NAME,
            DirectoryBundler.HYBRID_KEY_FILE_NAME,
            DirectoryBundler.ML_DSA_KEY_FILE_NAME,
        )
        // The directory can also belong to an account literally named a.conflicts.
        val locations = listOf("a" to "a", "a.conflicts" to "a", "a.conflicts" to "a.conflicts")
        for ((directory, owner) in locations) {
            for (identity in identities) {
                val marker = "keystore/team/$owner/$identity"
                val files = team + pair("team/$directory") + (marker to byteArrayOf(1))
                val fixture = Fixture(files)

                fixture.assertRefused(
                    fixture.delete("team") { listOf("team") },
                    "$marker must prevent deletion from pgp/team/$directory",
                )
            }
        }
    }

    @Test
    fun deletePgpKey_refusesUnknownConflictsWithDifferentCase() = runBlocking {
        val marker = "keystore/team/a/${DirectoryBundler.KEYRING_FILE_NAME}"
        val fixture = Fixture(team + pair("team/a.CONFLICTS") + (marker to byteArrayOf(1)))

        fixture.assertRefused(
            fixture.delete("team") { listOf("team") },
            "$marker must protect the owner's a.CONFLICTS store",
        )
    }

    @Test
    fun deletePgpKey_refusesAnInaccessibleKeystore() = runBlocking {
        val marker = "keystore/team/a/${DirectoryBundler.KEYRING_FILE_NAME}"
        val fixture = Fixture(team + nested + (marker to byteArrayOf(1)))
        val identity = File(fixture.root, marker).toPath()
        val directory = identity.parent
        assumeTrue("requires POSIX permissions", Files.getFileStore(directory).supportsFileAttributeView("posix"))
        val original = Files.getPosixFilePermissions(directory)
        val result = try {
            Files.setPosixFilePermissions(directory, emptySet())
            assumeTrue("requires a user who cannot traverse the keystore", !Files.exists(identity))
            fixture.delete("team") { listOf("team") }
        } finally {
            Files.setPosixFilePermissions(directory, original)
        }

        fixture.assertRefused(result, "deletion must stop if a device identity cannot be ruled out")
    }

    @Test
    fun deletePgpKey_deletesCopiesInDotConflictFolders() = runBlocking {
        assertDeletes(
            team + pair("team/.conflicts") + pair("team/..conflicts"),
            kept = mapOf("keystore/team/${DirectoryBundler.KEYRING_FILE_NAME}" to byteArrayOf(1)),
            known = listOf("team"),
        )
    }

    @Test
    fun deletePgpKey_deletesCopiesUnderOwnLinkedConflictStore() = runBlocking {
        val copies = team + pair("team/work")
        val fixture = Fixture(copies)
        val pgp = File(fixture.root, "pgp").toPath()
        assumeTrue("requires POSIX symbolic links", Files.getFileStore(pgp).supportsFileAttributeView("posix"))
        val link = Files.createSymbolicLink(pgp.resolve("team.conflicts"), pgp.resolve("team/work"))

        assertDeletes(copies, kept = emptyMap(), known = listOf("team"), fixture = fixture)
        assertTrue(Files.isSymbolicLink(link), "the conflict store link must remain intact")
    }

    @Test
    fun deletePgpKey_deletesTopLevelLinkToAnotherAccountsSecret() = runBlocking {
        val fixture = Fixture((team - "pgp/team/secret.asc") + nested)
        val account = File(fixture.root, "pgp/team").toPath()
        assumeTrue("requires POSIX symbolic links", Files.getFileStore(account).supportsFileAttributeView("posix"))
        val link = Files.createSymbolicLink(account.resolve("secret.asc"), account.resolve("a/secret.asc"))

        assertDeletes(team, kept = nested, fixture = fixture)
        assertFalse(Files.isSymbolicLink(link), "the listed secret link must be removed")
    }

    @Test
    fun deletePgpKey_deletesOrdinaryCopiesBesideBundledKeystoreFiles() = runBlocking {
        assertDeletes(
            team + pair("team/work/keys"),
            kept = mapOf(
                "keystore/team/work/keys/backup.p12" to byteArrayOf(1, 2),
                // Sync filters file names only, so it can deliver a folder with a reserved name.
                "keystore/team/work/keys/${DirectoryBundler.HYBRID_KEY_FILE_NAME}/backup.p12" to byteArrayOf(3),
            ),
            known = listOf("team"),
        )
    }

    @Test
    fun deletePgpKey_deletesCopiesWhenKeystoreFileSharesFolderName() = runBlocking {
        assertDeletes(
            team + pair("team/work") + pair("team/work/keys"),
            kept = mapOf("keystore/team/work" to byteArrayOf(1, 2)),
            known = listOf("team"),
        )
    }

    @Test
    fun deletePgpKey_refusesWhenKnownUsernamesFail() = runBlocking {
        val files = team + nested
        val fixture = Fixture(files)

        val result = fixture.delete("team") { throw IOException("account list unavailable") }

        assertIs<Outcome.Error>(result, "deletion must fail if the account list cannot be read")
        assertTrue(fixture.attempts.isEmpty(), "no delete may be attempted without the account list")
        fixture.assertUnchanged(files)
    }

    @Test
    fun deletePgpKey_skipsKnownConflictsWithDifferentCase() = runBlocking {
        Files.createDirectory(localDir.toPath().resolve("probe"))
        assumeTrue("requires a case-insensitive filesystem", File(localDir, "PROBE").isDirectory)

        assertDeletes(team, kept = pair("team/a.CONFLICTS"))
    }

    private fun keyGenerator(userId: String) = PgpKeys.createPgpKeyRingGenerator(
        userId = userId,
        algorithm = EDDSA,
        length = 256,
        expirationInSeconds = 0,
        password = "test-password",
        s2kCount = 0x60,
    )

    private fun pair(directory: String) = mapOf(
        "pgp/$directory/public.asc" to publicBytes,
        "pgp/$directory/secret.asc" to secretBytes,
    )

    private suspend fun assertDeletes(
        deleted: Map<String, ByteArray>,
        kept: Map<String, ByteArray>,
        userName: String = "team",
        known: List<String> = listOf("team", "team/a"),
        fixture: Fixture = Fixture(deleted + kept),
    ) {
        assertIs<Outcome.Success<Unit>>(fixture.delete(userName) { known }, "deletion must succeed for $userName")
        assertEquals(deleted.keys.sorted(), fixture.attempts.sorted(), "only $userName's copies may reach deleteFile")
        for (path in deleted.keys) assertFalse(File(fixture.root, path).exists(), "$path must be deleted")
        fixture.assertUnchanged(kept)
    }

    private inner class Fixture(private val files: Map<String, ByteArray>) {
        val root = Files.createTempDirectory(localDir.toPath(), "profile").toFile()
        val attempts = mutableListOf<String>()

        init {
            for ((path, bytes) in files) {
                val file = File(root, path)
                Files.createDirectories(file.parentFile.toPath())
                file.writeBytes(bytes)
            }
        }

        suspend fun delete(userName: String, known: () -> List<String>): Outcome<Unit> {
            val repository = LocalPgpRepository(
                platform = object : Platform() {
                    override fun getLocalPath() = root.absolutePath
                },
                coroutinesContextFacade = DefaultContextFacade(),
                pgpClient = PgpClient(),
                userPreferences = FakePreferences(userName, known),
                pgpTransferService = FakeTransferService,
                pgpPreferences = FakePgpPreferences,
                deleteFile = { file ->
                    attempts += file.relativeTo(root).invariantSeparatorsPath
                    Files.delete(file.toPath())
                },
            )
            return repository.deletePgpKey(publicRing.publicKey.keyID)
        }

        fun assertRefused(result: Outcome<Unit>, message: String) {
            val error = assertIs<Outcome.Error>(result, message)
            assertEquals(PgpFailure.DeleteKeyPairFailure, error.cause, "the inventory must refuse deletion")
            assertTrue(attempts.isEmpty(), "no delete may be attempted on refusal")
            assertUnchanged(files)
        }

        fun assertUnchanged(files: Map<String, ByteArray>) {
            for ((path, bytes) in files) {
                val file = File(root, path)
                assertTrue(file.isFile, "$path must be present")
                assertContentEquals(bytes, file.readBytes(), "$path must remain byte-for-byte unchanged")
            }
        }
    }

    private class FakePreferences(
        private val userName: String,
        private val known: () -> List<String>,
    ) : UserPreferences {
        override suspend fun getUser() = AppUser.LoggedIn(userName, Password("password", "salt"))
        override suspend fun getKnownUsernames() = known()
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId() = "pgp-account-boundary-test"
        override suspend fun clear() = Unit
    }

    private object FakeTransferService : PgpTransferService {
        override suspend fun pullPgpBundle(device: TrustedDevice, port: Int): Outcome<ByteArray> =
            error("unexpected pull")

        override suspend fun transferPgpBundle(
            decryptedBundleBytes: ByteArray,
            fileName: String,
            device: TrustedDevice,
            port: Int,
        ): Outcome<Unit> = error("unexpected push")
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
