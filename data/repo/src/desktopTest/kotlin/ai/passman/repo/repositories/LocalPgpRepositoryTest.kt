package ai.passman.repo.repositories

import ai.passman.domain.pgp.ExportPgpPrivateKey
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.keys.model.ECDSA
import ai.passman.keys.model.EDDSA
import ai.passman.keys.model.RSA
import ai.passman.pgp.bundled.BundledDeveloperKey
import ai.passman.pgp.WrongPassphraseException
import ai.passman.pgp.service.PgpClient
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpKeys
import ai.passman.crypto.io.ArtifactDirectoryLock
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.platform.transfer.PgpTransferService
import ai.passman.crypto.io.DurableFiles
import ai.passman.crypto.io.DurableWriter
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.repo.Platform
import ai.passman.repo.clearCryptOutputs
import ai.passman.repo.datamapper.toAlgorithm
import ai.passman.domain.base.DefaultContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.domain.pgp.model.PgpPrivateKeyExport
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.domain.pgp.model.PgpVerifiedText
import ai.passman.domain.pgp.model.SubKeyAction
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.pgp.model.UserIdAction
import ai.passman.domain.pgp.repository.PgpPreferences
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.Base64
import java.util.Date
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.BCPGInputStream
import org.bouncycastle.bcpg.BCPGOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PacketTags
import org.bouncycastle.bcpg.PaddingPacket
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.bcpg.SecretKeyPacket
import org.bouncycastle.bcpg.SecretSubkeyPacket
import org.bouncycastle.bcpg.SignaturePacket
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.bcpg.TrustPacket
import org.bouncycastle.bcpg.UserIDPacket
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPKeyPair
import org.bouncycastle.openpgp.PGPObjectFactory
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPairGeneratorProvider

class LocalPgpRepositoryTest {
    private lateinit var localDir: File
    private lateinit var pgpUserDir: File
    private lateinit var repository: LocalPgpRepository
    private lateinit var pgpPreferences: FakePgpPreferences
    private lateinit var userPreferences: FakePreferences
    private lateinit var publicRing: PGPPublicKeyRing
    private lateinit var secretRing: PGPSecretKeyRing

    private val developerKeyFile get() = File(pgpUserDir, BundledDeveloperKey.FILE_NAME)

    private val secretRingFile get() = File(pgpUserDir, "key_secret_ring.asc")
    private val publicRingFile get() = File(pgpUserDir, "key_public_ring.asc")
    private fun File.ref(key: PGPPublicKey) = PgpKeyRef(absolutePath, key.fingerprint.joinToString("") { "%02X".format(it) })
    private val senderFile get() = File(localDir, "sender.asc")

    private class FakePlatform(private val localPath: File) : Platform() {
        override fun getLocalPath(): String = localPath.absolutePath
        var beforeOutput: () -> Unit = {}
        override fun cryptOutputPath(sourcePath: String): String {
            beforeOutput()
            return super.cryptOutputPath(sourcePath)
        }
    }

    private class FakePreferences : UserPreferences {
        var userName = "alice"
        var onRead: () -> Unit = {}
        override suspend fun getUser(): AppUser {
            onRead()
            return AppUser.LoggedIn(userName, Password("password", "salt"))
        }
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId(): String = "pgp-repository-test"
        override suspend fun clear() = Unit
    }

    private class FakePgpPreferences : PgpPreferences {
        val developerKeyImportedFor = mutableSetOf<String>()
        private val preferredSigningKeys = mutableMapOf<String, String>()
        var failPreferredSigningKeyRead = false
        override suspend fun getPgpKeyList(): List<PgpKey> = emptyList()
        override suspend fun addPgpKey(pgpKey: PgpKey) = Unit
        override suspend fun addPgpKeys(pgpKeys: List<PgpKey>) = Unit
        override suspend fun getPreferredSigningKeyFingerprint(userName: String): String? {
            if (failPreferredSigningKeyRead) error("Preference unavailable")
            return preferredSigningKeys[userName]
        }
        override suspend fun setPreferredSigningKeyFingerprint(userName: String, fingerprint: String) {
            preferredSigningKeys[userName] = fingerprint
        }
        override suspend fun isDeveloperKeyImported(userName: String): Boolean =
            userName in developerKeyImportedFor
        override suspend fun setDeveloperKeyImported(userName: String) {
            developerKeyImportedFor += userName
        }
    }

    private class FakeTransferService : PgpTransferService {
        private var bundle = ByteArray(0)

        override suspend fun transferPgpBundle(
            decryptedBundleBytes: ByteArray,
            fileName: String,
            device: TrustedDevice,
            port: Int,
        ): Outcome<Unit> {
            bundle = decryptedBundleBytes
            return Outcome.Success(Unit)
        }

        override suspend fun pullPgpBundle(device: TrustedDevice, port: Int): Outcome<ByteArray> =
            Outcome.Success(bundle)
    }

    @BeforeTest
    fun setUp() {
        localDir = Files.createTempDirectory("local-pgp-repository-test").toFile()
        pgpUserDir = File(localDir, "pgp/alice").apply { mkdirs() }

        // Real ring files, named the way createPgpKey names them. Sorted by name the public
        // ring is read BEFORE the secret ring ('p' < 's'), so a last-file-wins dedup would let
        // the secret ring's synthesized public entry take over the listed public path.
        val generator = PgpKeys.createPgpKeyRingGenerator(
            userId = "Test User <test@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "test-password",
        )
        secretRing = generator.generateSecretKeyRing()
        publicRing = generator.generatePublicKeyRing()
        PgpKeys.saveSecretKeyRingToFile(secretRing, secretRingFile.absolutePath)
        PgpKeys.savePublicKeyRingToFile(publicRing, publicRingFile.absolutePath)

        pgpPreferences = FakePgpPreferences()
        userPreferences = FakePreferences()
        repository = LocalPgpRepository(
            platform = FakePlatform(localDir),
            coroutinesContextFacade = DefaultContextFacade(),
            pgpClient = PgpClient(),
            userPreferences = userPreferences,
            pgpTransferService = FakeTransferService(),
            pgpPreferences = pgpPreferences,
        )
    }

    @AfterTest
    fun tearDown() {
        localDir.deleteRecursively()
    }

    @Test
    fun preferredSigningKeyFingerprintRoundTripsForTheLoggedInAccount() = runBlocking {
        val fingerprint = publicRingFile.ref(publicRing.publicKey).primaryFingerprint

        repository.setPreferredSigningKeyFingerprint(fingerprint)

        assertTrue(repository.getPreferredSigningKeyFingerprint() == fingerprint)
        userPreferences.userName = "bob"
        assertTrue(repository.getPreferredSigningKeyFingerprint() == null)
        userPreferences.userName = "alice"
        assertTrue(repository.getPreferredSigningKeyFingerprint() == fingerprint)
    }

    @Test
    fun preferredSigningKeyRoundTripsForTheLoggedInAccount() = runBlocking {
        val fingerprint = publicRingFile.ref(publicRing.publicKey).primaryFingerprint

        repository.setPreferredSigningKeyFingerprint(fingerprint)

        assertEquals(fingerprint, repository.getPreferredSigningKeyFingerprint())
        userPreferences.userName = "bob"
        assertNull(repository.getPreferredSigningKeyFingerprint())
    }

    @Test
    fun preferredSigningKeyReturnsNullWhenTheStoreThrowsOnRead() = runBlocking {
        pgpPreferences.failPreferredSigningKeyRead = true

        assertNull(repository.getPreferredSigningKeyFingerprint())
    }

    // Neither half of the sender's ring belongs to Alice until the test imports it.
    private fun signForAlice(): Pair<PGPPublicKey, String> {
        val generator = PgpKeys.createPgpKeyRingGenerator(
            userId = "Sender <sender@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "sender-password",
            s2kCount = 0x60,
        )
        val certificate = generator.generatePublicKeyRing()
        val secret = File(localDir, "sender-secret.asc")
        PgpKeys.saveSecretKeyRingToFile(generator.generateSecretKeyRing(), secret.absolutePath)
        PgpKeys.savePublicKeyRingToFile(certificate, senderFile.absolutePath)
        val encrypted = PgpClient().signAndEncrypt(
            "hello", publicRingFile.ref(publicRing.publicKey), secret.ref(certificate.publicKey), "sender-password",
        )
        return certificate.publicKey to assertIs<Outcome.Success<String>>(encrypted).value
    }

    @Test
    fun combinedFilesKeepTheSelectedIdentitiesEvenWithMatchingUserIds() = runBlocking<Unit> {
        val second = PgpKeys.createPgpKeyRingGenerator(
            userId = publicRing.publicKey.userIDs.next(),
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "second-password",
            s2kCount = 0x60,
        )
        val secondPublic = second.generatePublicKeyRing()
        publicRingFile.writeBytes(publicRing.encoded + secondPublic.encoded)
        secretRingFile.writeBytes(second.generateSecretKeyRing().encoded + secretRing.encoded)
        val keys = repository.getKeys()
        assertEquals(2, keys.size)
        assertTrue(keys.all { it.canSign && it.publicKey.fingerprint == it.secretKey?.fingerprint })
        val recipient = keys.single { it.publicKey.keyId == secondPublic.publicKey.keyID }
        val sender = keys.single { it.publicKey.keyId == publicRing.publicKey.keyID }
        val to = PgpKeyRef(recipient.publicKey.path, recipient.publicKey.fingerprint)
        val from = PgpKeyRef(requireNotNull(sender.secretKey).path, sender.publicKey.fingerprint)
        val encrypted = assertIs<Outcome.Success<String>>(
            repository.signAndEncrypt("exact", to, from, "test-password"),
        ).value
        val result = repository.verifyAndDecrypt(
            encrypted, to.copy(path = requireNotNull(recipient.secretKey).path), "second-password",
        )
        val decrypted = assertIs<Outcome.Success<PgpDecryption>>(result).value
        assertEquals("exact", decrypted.output)
        assertEquals(from.primaryFingerprint, assertIs<PgpSignatureStatus.Verified>(decrypted.signature).primaryFingerprint)
        assertIs<Outcome.Error>(repository.decryptPgpMessage(encrypted, from, "test-password"))

        // A sync replaced the file while the tool was open.
        publicRingFile.writeBytes(publicRing.encoded)
        assertIs<Outcome.Error>(repository.signAndEncrypt("exact", to, from, "test-password"))
    }

    @Test
    fun verifyAndDecrypt_findsTheImportedSender() = runBlocking<Unit> {
        val (sender, encrypted) = signForAlice()
        assertIs<Outcome.Success<Unit>>(repository.importPgpFile(senderFile.absolutePath))
        val input = File(localDir, "message.asc").apply { writeText(encrypted) }
        val result = repository.verifyAndDecrypt(encrypted, secretRingFile.ref(publicRing.publicKey), "test-password")
        val file = repository.verifyAndDecryptFile(input.absolutePath, secretRingFile.ref(publicRing.publicKey), "test-password")

        val expected = PgpSignatureStatus.Verified(
            sender.fingerprint.joinToString("") { "%02X".format(it) },
            sender.keyID,
            sender.userIDs.next(),
        )
        assertEquals(PgpDecryption("hello", expected), assertIs<Outcome.Success<PgpDecryption>>(result).value)
        val saved = assertIs<Outcome.Success<PgpDecryption>>(file).value
        assertEquals(expected, saved.signature)
        assertEquals("hello", File(saved.output).readText())
    }

    @Test
    fun verifyAndDecrypt_reportsTheMissingSender() = runBlocking<Unit> {
        val (sender, encrypted) = signForAlice()
        val result = repository.verifyAndDecrypt(encrypted, secretRingFile.ref(publicRing.publicKey), "test-password")

        val error = assertIs<Outcome.Error>(result)
        assertEquals(sender.keyID, assertIs<PgpFailure.SignerKeyNotFound>(error.cause).keyId)
    }

    @Test
    fun verifyAndDecrypt_ignoresAnUnlistedSecondArmoredBlock() = runBlocking<Unit> {
        val (sender, encrypted) = signForAlice()
        publicRingFile.appendBytes(senderFile.readBytes())

        assertEquals(publicRing.publicKey.keyID, repository.getKeys().single().publicKey.keyId)
        val result = repository.verifyAndDecrypt(encrypted, secretRingFile.ref(publicRing.publicKey), "test-password")
        val error = assertIs<Outcome.Error>(result)
        assertEquals(sender.keyID, assertIs<PgpFailure.SignerKeyNotFound>(error.cause).keyId)
    }

    @Test
    fun verifyAndDecrypt_ignoresTheSenderInAnotherAccount() = runBlocking<Unit> {
        val (sender, encrypted) = signForAlice()
        val otherAccount = File(localDir, "pgp/bob").apply { mkdirs() }
        senderFile.copyTo(File(otherAccount, senderFile.name))
        val input = File(localDir, "message.asc").apply { writeText(encrypted) }
        val result = repository.verifyAndDecrypt(encrypted, secretRingFile.ref(publicRing.publicKey), "test-password")
        val file = repository.verifyAndDecryptFile(input.absolutePath, secretRingFile.ref(publicRing.publicKey), "test-password")

        for (outcome in listOf(result, file)) {
            val error = assertIs<Outcome.Error>(outcome)
            assertEquals(sender.keyID, assertIs<PgpFailure.SignerKeyNotFound>(error.cause).keyId)
        }
    }

    /**
     * A durable write that dies after its block has run, staging into a throwaway file and never
     * touching the target — what `DurableFiles` does on a failure. A `createKey` still writing
     * through a truncating `FileOutputStream` never calls this at all and damages the real ring.
     */
    private class ThrowsAfterWriting : DurableWriter {
        override fun write(
            target: File,
            onTempCreated: (File) -> Unit,
            block: (java.io.OutputStream) -> Unit,
        ) {
            val scratch = Files.createTempFile("discarded", ".tmp").toFile()
            try {
                scratch.outputStream().use { block(it) }
            } finally {
                scratch.delete()
            }
            error("disk full")
        }
    }

    @Test
    fun createPgpKey_refusesRsa2048WithoutCreatingFiles() = runBlocking<Unit> {
        val before = pgpUserDir.list()!!.toSet()

        val outcome = repository.createPgpKey(
            name = "fresh",
            email = "someone@example.com",
            password = "test-password",
            algorithm = PgpKeyAlgorithm.RSA_ENCRYPT,
            length = 2048,
            expiration = 0,
        )

        val error = assertIs<Outcome.Error>(outcome, "Creating an RSA-2048 key must fail")
        assertEquals("RSA keys must have at least 3072 bits", error.message, "Creation must explain the RSA minimum")
        assertEquals(before, pgpUserDir.list()!!.toSet(), "Refusing RSA-2048 must leave the key directory unchanged")
    }

    /**
     * Creation writes through PgpKeys directly. A failure outcome alone would also pass if a
     * truncating secret write succeeded and only the subsequent public write used the writer.
     */
    @Test
    fun createPgpKey_publishesNoSecretRingWhenTheWriteFails() = runBlocking<Unit> {
        secretRingFile.delete()
        publicRingFile.delete()
        val failing = LocalPgpRepository(
            platform = FakePlatform(localDir),
            coroutinesContextFacade = DefaultContextFacade(),
            pgpClient = PgpClient(),
            userPreferences = FakePreferences(),
            pgpTransferService = FakeTransferService(),
            pgpPreferences = pgpPreferences,
            durable = ThrowsAfterWriting(),
        )

        val outcome = failing.createPgpKey(
            name = "fresh",
            email = "someone@example.com",
            password = "test-password",
            algorithm = PgpKeyAlgorithm.RSA_SIGN,
            length = 3072,
            expiration = 0,
        )

        assertIs<Outcome.Error>(outcome)
        assertFalse(
            File(pgpUserDir, "fresh_secret_ring.asc").exists(),
            "a half-written secret ring must never be published",
        )
    }

    private fun removeFixtureFiles() {
        check(secretRingFile.delete())
        check(publicRingFile.delete())
    }

    private suspend fun LocalPgpRepository.createEd25519Key(name: String) = createPgpKey(
        name = name,
        email = "alice@example.com",
        password = "test-password",
        algorithm = PgpKeyAlgorithm.ED25519,
        length = 256,
        expiration = 0,
    )

    private suspend fun assertAddedKey(name: String, previous: List<PgpKeyPair> = emptyList()) {
        val keys = repository.getKeys()
        val oldFingerprints = previous.map { it.publicKey.fingerprint }
        val fingerprints = keys.map { it.publicKey.fingerprint }.toSet()
        assertEquals(previous.size + 1, fingerprints.size, "creation must add a distinct fingerprint")
        assertEquals(fingerprints.size, keys.size, "each fingerprint must be listed once")
        assertTrue(fingerprints.containsAll(oldFingerprints), "all previous fingerprints must remain listed")
        val added = keys.single { it.publicKey.fingerprint !in oldFingerprints }
        val userId = assertNotNull(added.publicKey.userIds.singleOrNull(), "the new key must have one user ID")
        assertEquals(name, userId.name, "the user ID must keep the supplied name")
        assertEquals("alice@example.com", userId.email, "the user ID must keep the supplied email")
        val secret = assertNotNull(added.secretKey, "the new key must have a secret ring")
        assertEquals(added.publicKey.fingerprint, secret.fingerprint, "the new rings must belong to the same key")

        // A secret ring alone also produces a public entry in the listing.
        val files = setOf(File(added.publicKey.path), File(secret.path))
        assertEquals(2, files.size, "the new key must have separate public and secret files")
        assertTrue(files.all { it.isFile && it.parentFile == pgpUserDir }, "both rings must be direct account files")
        val oldFiles = previous.flatMap { listOfNotNull(it.publicKey.path, it.secretKey?.path) }.map { File(it) }
        assertEquals(files, pgpUserDir.listFiles()!!.toSet() - oldFiles, "only the new pair may be added")
    }

    @Test
    fun createPgpKey_keepsASlashInTheUserIdWithoutCreatingASubdirectory() = runBlocking {
        removeFixtureFiles()

        assertIs<Outcome.Success<String>>(repository.createEd25519Key("A/B"), "a slash is valid in a user ID")

        assertFalse(pgpUserDir.listFiles()!!.any { it.isDirectory }, "a slash must not create a subdirectory")
        assertAddedKey("A/B")
    }

    @Test
    fun createPgpKey_keepsFilesInsideTheAccountForAParentPath() = runBlocking {
        removeFixtureFiles()
        val root = File(localDir, "pgp")
        fun outsideAccount() = root.walkTopDown().onEnter { it != pgpUserDir }.toSet()
        // The first lock acquisition creates a persistent sibling of the account directory.
        ArtifactDirectoryLock.withLock(pgpUserDir) {}
        val before = outsideAccount()

        assertIs<Outcome.Success<String>>(repository.createEd25519Key("../x"), "the name ../x must be accepted")

        assertEquals(before, outsideAccount(), "creation must not add anything outside the account directory")
        assertAddedKey("../x")
    }

    @Test
    fun createPgpKey_preservesAnImportedPublicRingWithTheSameName() = runBlocking {
        removeFixtureFiles()
        val imported = File(pgpUserDir, "Alice_public_ring.asc")
        val bytes = publicRing.encoded
        imported.writeBytes(bytes)
        val before = repository.getKeys()
        assertEquals(1, before.size, "the imported certificate must be listed")
        assertNull(before.single().secretKey, "the imported certificate must be public only")

        assertIs<Outcome.Success<String>>(repository.createEd25519Key("Alice"), "a public file must not block creation")

        assertTrue(bytes.contentEquals(imported.readBytes()), "creation must preserve the imported public ring")
        assertAddedKey("Alice", before)
    }

    @Test
    fun createPgpKey_preservesBothMultiRingFilesWithTheSameName() = runBlocking {
        removeFixtureFiles()
        val other = PgpKeys.createPgpKeyRingGenerator(
            userId = "Other <other@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "other-password",
            s2kCount = 0x60,
        )
        val secrets = File(pgpUserDir, "Alice_secret_ring.asc")
        val certificates = File(pgpUserDir, "Alice_public_ring.asc")
        secrets.outputStream().use { out ->
            ArmoredOutputStream(out).use {
                secretRing.encode(it)
                other.generateSecretKeyRing().encode(it)
            }
        }
        certificates.outputStream().use { out ->
            ArmoredOutputStream(out).use {
                publicRing.encode(it)
                other.generatePublicKeyRing().encode(it)
            }
        }
        val secretBytes = secrets.readBytes()
        val publicBytes = certificates.readBytes()
        val before = repository.getKeys()
        assertEquals(2, before.size, "both original keys must be listed")

        assertIs<Outcome.Success<String>>(repository.createEd25519Key("Alice"), "two occupied files must not block creation")

        assertTrue(secretBytes.contentEquals(secrets.readBytes()), "creation must preserve both secret rings")
        assertTrue(publicBytes.contentEquals(certificates.readBytes()), "creation must preserve both public rings")
        assertAddedKey("Alice", before)
    }

    @Test
    fun createPgpKey_leavesASecretOnlyImportUnpaired() = runBlocking {
        removeFixtureFiles()
        val imported = File(pgpUserDir, "Alice_secret_ring.asc")
        val bytes = secretRing.encoded
        imported.writeBytes(bytes)
        val before = repository.getKeys()
        assertNotNull(before.singleOrNull()?.secretKey, "the secret-only import must be listed")

        assertIs<Outcome.Success<String>>(repository.createEd25519Key("Alice"), "a secret-only import must not block creation")

        assertTrue(bytes.contentEquals(imported.readBytes()), "creation must preserve the imported secret ring")
        assertFalse(File(pgpUserDir, "Alice_public_ring.asc").exists(), "creation must not pair an import by name")
        assertAddedKey("Alice", before)
    }

    private suspend fun interruptAfterSecretWrite(): PgpKey {
        removeFixtureFiles()
        val writer = object : DurableWriter {
            var writes = 0
            override fun write(target: File, onTempCreated: (File) -> Unit, block: (java.io.OutputStream) -> Unit) {
                if (++writes == 2) error("disk full")
                DurableFiles.write(target, onTempCreated, block)
            }
        }
        val failing = LocalPgpRepository(
            platform = FakePlatform(localDir),
            coroutinesContextFacade = DefaultContextFacade(),
            pgpClient = PgpClient(),
            userPreferences = userPreferences,
            pgpTransferService = FakeTransferService(),
            pgpPreferences = pgpPreferences,
            durable = writer,
        )

        val failure = assertIs<Outcome.Error>(failing.createEd25519Key("Alice"), "a failed public write must be reported")
        assertEquals(PgpFailure.PublicKeyFileNotWritten, failure.cause, "a published secret needs a distinct failure")
        assertEquals(2, writer.writes, "the failure must occur on the second write")
        val key = assertNotNull(repository.getKeys().singleOrNull(), "the interrupted key must be listed")
        assertFalse(key.hasPublicKeyFile, "a synthesized certificate is not a public file")
        val secret = assertNotNull(key.secretKey, "the published secret must survive")
        assertEquals(listOf(File(secret.path)), pgpUserDir.listFiles()!!.toList(), "only the secret should be published")
        return secret
    }

    @Test
    fun createPgpKey_canRetryAfterThePublicWriteFails() = runBlocking {
        val file = File(interruptAfterSecretWrite().path)
        val bytes = file.readBytes()

        assertIs<Outcome.Success<String>>(repository.createEd25519Key("Alice"), "creation must succeed after interruption")
        assertTrue(bytes.contentEquals(file.readBytes()), "retrying must preserve the previously published secret ring")
    }

    @Test
    fun createPgpKey_allocatesDistinctPairsForTheSameNameAndEmail() = runBlocking {
        removeFixtureFiles()
        val first = assertIs<Outcome.Success<String>>(repository.createEd25519Key("Alice"), "the first creation must succeed")
        assertEquals("Alice", first.value, "an available name must be returned unchanged")
        assertAddedKey("Alice")
        val before = repository.getKeys()

        val second = assertIs<Outcome.Success<String>>(repository.createEd25519Key("Alice"), "the user ID must be reusable")

        assertEquals("Alice-2", second.value, "the second creation must return the next available name")
        assertAddedKey("Alice", before)
        assertEquals(4, pgpUserDir.listFiles()!!.size, "two creations must leave four files")
    }

    @Test
    fun pgpStorageBaseName_keepsOrdinaryNamesAndBoundsSafeComponents() {
        for (name in listOf("Alice", "Renée Lee", "A.B-2", "田中")) {
            assertEquals(name, pgpStorageBaseName(name), "an ordinary name must be kept verbatim")
        }
        assertEquals("A_B", pgpStorageBaseName("A/B"), "slashes must not create nested paths")
        assertEquals("key", pgpStorageBaseName(".."), "a parent component needs a fallback")
        assertEquals("key", pgpStorageBaseName(""), "an empty name needs a fallback")
        assertEquals("_CON", pgpStorageBaseName("CON."), "a trimmed device name must be safe on Windows")
        assertEquals("Alice", pgpStorageBaseName(" . .Alice. . "), "leading and trailing spaces and dots must go")
        for (char in "\\<>:\"|?*\u0000\u007f\u0085\uD800\uDC00") {
            assertEquals("a_b", pgpStorageBaseName("a${char}b"), "invalid characters must be replaced individually")
        }
        assertEquals("a_b", pgpStorageBaseName("a🔑b"), "each supplementary code point must become one underscore")
        assertEquals("猫".repeat(66), pgpStorageBaseName("猫".repeat(300)), "the 200-byte cap must keep whole characters")
    }

    @Test
    fun createPgpKey_stagesBothRingsForALongNameWithSupplementaryCharacters() = runBlocking {
        removeFixtureFiles()
        val name = "猫" + "🔑".repeat(300)

        val result = repository.createEd25519Key(name)

        val created = assertIs<Outcome.Success<String>>(result, "the durable writer must publish both rings")
        assertEquals("猫" + "_".repeat(197), created.value, "the storage name must fit in 200 UTF-8 bytes")
        assertAddedKey(name)
    }

    @Test
    fun createPgpKey_skipsOccupiedDirectoryEntries() = runBlocking {
        removeFixtureFiles()
        val directory = File(pgpUserDir, "Alice_secret_ring.asc")
        check(directory.mkdir())
        val occupied = File(pgpUserDir, "Alice-2_public_ring.asc")
        if (File.separatorChar == '\\') {
            check(occupied.mkdir())
        } else {
            Files.createSymbolicLink(occupied.toPath(), File(pgpUserDir, "missing").toPath())
        }

        val created = assertIs<Outcome.Success<String>>(repository.createEd25519Key("Alice"), "occupied names must be skipped")

        assertEquals("Alice-3", created.value, "either occupied half must reserve its pair")
        assertTrue(directory.isDirectory, "creation must preserve a directory at the secret path")
        assertTrue(occupied.isDirectory || Files.isSymbolicLink(occupied.toPath()), "creation must preserve the public entry")
        assertTrue(File(pgpUserDir, "Alice-3_secret_ring.asc").isFile, "the secret must use the allocated name")
        assertTrue(File(pgpUserDir, "Alice-3_public_ring.asc").isFile, "the public file must use the allocated name")
    }

    @Test
    fun createPublicKeyFile_makesAnInterruptedKeyExportable() = runBlocking {
        val secret = interruptAfterSecretWrite()
        val file = File(secret.path)
        val before = file.readBytes()
        val ring = PgpKeys.loadSecretKeyRing(secret.path)
        assertIs<Outcome.Error>(repository.exportPublicKey(secret.keyId), "a secret alone must not be exported")

        val result = repository.createPublicKeyFile(secret.keyId)

        assertIs<Outcome.Success<Unit>>(result, "explicit recovery must publish the missing public ring")
        assertTrue(file.readBytes().contentEquals(before), "recovery must leave the secret file unchanged")
        val pair = repository.getKeys().single()
        assertTrue(pair.hasPublicKeyFile, "the recovered key must have a real public file")
        assertEquals("Alice_public_ring.asc", pair.publicKey.fileName, "recovery must use the available sibling")
        val export = repository.exportPublicKey(secret.keyId)
        val path = assertIs<Outcome.Success<String>>(export, "the recovered certificate must be exportable").value
        val exported = PgpKeys.loadPublicKeyRing(path)
        assertEquals(
            ring.publicKeys.asSequence().map { it.fingerprint.toList() }.toList(),
            exported.publicKeys.asSequence().map { it.fingerprint.toList() }.toList(),
            "the export must contain the primary key and every subkey of the published secret",
        )
    }

    @Test
    fun createPublicKeyFile_allocatesASafeNameForAnImportedSecret() = runBlocking {
        removeFixtureFiles()
        val prefix = "a".repeat(63)
        val secret = File(pgpUserDir, prefix + "🔑_secret_ring.asc")
        val bytes = secretRing.encoded
        secret.writeBytes(bytes)

        val result = repository.createPublicKeyFile(secretRing.publicKey.keyID)

        assertIs<Outcome.Success<Unit>>(result, "a surrogate pair at the staging cutoff must not block recovery")
        assertTrue(secret.readBytes().contentEquals(bytes), "recovery must leave the imported secret unchanged")
        val pair = assertNotNull(repository.getKeys().singleOrNull(), "both files must be listed as one key")
        assertEquals(secret.absolutePath, pair.secretKey?.path, "the pair must retain the original secret path")
        assertTrue(pair.hasPublicKeyFile, "the recovered key must have a real public file")
        assertEquals(prefix + "__public_ring.asc", pair.publicKey.fileName, "recovery must allocate a safe public name")
    }

    @Test
    fun createPublicKeyFile_pairsByFingerprintWhenTheNamesMatchButTheKeysDiffer() = runBlocking {
        removeFixtureFiles()
        val other = PgpKeys.createPgpKeyRingGenerator(
            userId = "Other <other@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "other-password",
            s2kCount = 0x60,
        ).generatePublicKeyRing()
        val secret = File(pgpUserDir, "Alice_secret_ring.asc").apply { writeBytes(secretRing.encoded) }
        val certificate = File(pgpUserDir, "Alice_public_ring.asc").apply { writeBytes(other.encoded) }
        val keys = repository.getKeys()
        assertEquals(2, keys.size, "a matching file name must not merge unrelated keys")
        val x = keys.single { it.publicKey.keyId == secretRing.publicKey.keyID }
        val y = keys.single { it.publicKey.keyId == other.publicKey.keyID }
        assertNotNull(x.secretKey, "the secret must stay with its own fingerprint")
        assertFalse(x.hasPublicKeyFile, "an unrelated certificate cannot complete the pair")
        assertNull(y.secretKey, "the other certificate must remain public only")
        assertTrue(y.hasPublicKeyFile, "the public-only key has a real public ring")

        val result = repository.createPublicKeyFile(x.publicKey.keyId)

        assertIs<Outcome.Success<Unit>>(result, "a mismatched sibling must not block recovery")
        assertTrue(secret.readBytes().contentEquals(secretRing.encoded), "the original secret must be unchanged")
        assertTrue(certificate.readBytes().contentEquals(other.encoded), "the unrelated public key must be unchanged")
        val created = File(pgpUserDir, "Alice-2_public_ring.asc")
        assertEquals(setOf(secret, certificate, created), pgpUserDir.listFiles()!!.toSet(), "only a new public file may be added")
        assertOnlyPublicRing(created.readBytes())
        val recovered = repository.getKey(x.publicKey.keyId)
        assertEquals(created.absolutePath, recovered?.publicKey?.path, "the new certificate must pair with the secret")
    }

    @Test
    fun createPublicKeyFile_selectsTheRequestedRingAndKeepsPublicOnlySubkeys() = runBlocking<Unit> {
        removeFixtureFiles()
        val first = PgpKeys.createPgpKeyRingGenerator(
            userId = "First <first@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "first-password",
            s2kCount = 0x60,
        ).generateSecretKeyRing()
        val subkey = publicRing.publicKeys.asSequence().first { !it.isMasterKey }
        val bytes = first.encoded + secretRing.secretKey.encoded + subkey.encoded
        val collection = File(pgpUserDir, "collection.pgp").apply { writeBytes(bytes) }

        val result = repository.createPublicKeyFile(secretRing.publicKey.keyID)

        assertIs<Outcome.Success<Unit>>(result, "a collection must allow recovery by fingerprint")
        assertTrue(bytes.contentEquals(collection.readBytes()), "the secret collection must remain intact")
        val recovered = assertOnlyPublicRing(File(pgpUserDir, "collection_public_ring.asc").readBytes())
        assertNotNull(recovered.getPublicKey(subkey.fingerprint), "the public-only subkey must survive recovery")
    }

    @Test
    fun createPublicKeyFile_refusesExistingCertificatesWithOrWithoutASecret() = runBlocking {
        for (withSecret in listOf(true, false)) {
            if (!withSecret) check(secretRingFile.delete())
            val before = pgpUserDir.listFiles()!!.associateWith { it.readBytes() }

            val result = repository.createPublicKeyFile(publicRing.publicKey.keyID)

            assertIs<Outcome.Error>(result, "a key with a real certificate must refuse recovery")
            assertEquals(before.keys, pgpUserDir.listFiles()!!.toSet(), "refusal must not add or remove any files")
            for ((file, bytes) in before) {
                assertTrue(bytes.contentEquals(file.readBytes()), "refusal must leave ${file.name} unchanged")
            }
        }
    }

    @Test
    fun createPublicKeyFile_refusesAnUnsupportedSubkey() = runBlocking {
        check(publicRingFile.delete())
        secretRingFile.writeBytes(secretRing.encoded + unknownAlgorithmSubkeyPacket())

        val result = repository.createPublicKeyFile(secretRing.publicKey.keyID)

        val failure = assertIs<Outcome.Error>(result, "recovery must refuse a certificate it cannot fully read")
        assertIs<PgpFailure.UnsupportedKeyAlgorithm>(failure.cause, "the unsupported algorithm must be reported")
        assertFalse(publicRingFile.exists(), "recovery must not publish an incomplete certificate")
    }

    @Test
    fun getKeys_listsExportsAndDeletesExistingKeysWithUnusualFileNames() = runBlocking {
        removeFixtureFiles()
        val names = mutableListOf(" leading space.asc", "a".repeat(220) + ".asc")
        if (File.separatorChar != '\\') names += listOf("trailing.", "with:colon.asc")
        for (name in names) {
            val file = File(pgpUserDir, name)
            file.writeBytes(publicRing.encoded)

            val listed = repository.getKeys().singleOrNull()?.publicKey
            assertEquals(file.absolutePath, listed?.path, "listing must keep the existing path for '$name'")
            val exported = repository.exportPublicKey(publicRing.publicKey.keyID)
            val path = assertIs<Outcome.Success<String>>(exported, "public export must accept '$name'").value
            assertOnlyPublicRing(File(path).readBytes())
            assertIs<Outcome.Success<Unit>>(repository.deletePgpKey(publicRing.publicKey.keyID), "delete must accept '$name'")
            assertFalse(file.exists(), "delete must remove '$name' from the account")
        }
    }

    /**
     * The developer key staged with `writeBytes` and then renamed. The rename was atomic, so an
     * ordinary failure could not truncate the live file — but nothing fsynced the staged bytes, so a
     * power cut could land the rename ahead of the data and publish a partial key.
     */
    @Test
    fun importBundledDeveloperKey_publishesNothingWhenTheWriteFails() = runBlocking<Unit> {
        val failing = LocalPgpRepository(
            platform = FakePlatform(localDir),
            coroutinesContextFacade = DefaultContextFacade(),
            pgpClient = PgpClient(),
            userPreferences = FakePreferences(),
            pgpTransferService = FakeTransferService(),
            pgpPreferences = pgpPreferences,
            durable = ThrowsAfterWriting(),
        )

        failing.importBundledDeveloperKey(force = false)

        assertFalse(developerKeyFile.exists(), "a half-written developer key must never be published")
    }

    @Test
    fun getKeys_labelsBothNistAndCurve25519SubkeysAsEcdh() = runBlocking {
        val outcome = repository.createPgpKey(
            name = "NIST",
            email = "nist@example.com",
            password = "test-password",
            algorithm = PgpKeyAlgorithm.ECDSA_ECDH,
            length = 384,
            expiration = 0,
        )
        assertIs<Outcome.Success<String>>(outcome)

        val pairs = repository.getKeys()
        assertEquals(2, pairs.size)
        for (pair in pairs) {
            assertEquals("ECDH", pair.publicKey.subKeys.single().algorithm)
            assertEquals("ECDH", assertNotNull(pair.secretKey).subKeys.single().algorithm)
        }
    }

    @Test
    fun getKeys_labelsMlKemSubkeysOnEd25519RsaAndP384Rings() = runBlocking {
        saveWithMlKemSubkey("key", publicRing, secretRing)
        for ((algorithm, length) in listOf(RSA to 3072, ECDSA to 384)) {
            val generator = PgpKeys.createPgpKeyRingGenerator(
                userId = "$algorithm <user@example.com>",
                algorithm = algorithm,
                length = length,
                expirationInSeconds = 0,
                password = "test-password",
                s2kCount = 0x60,
            )
            saveWithMlKemSubkey("$algorithm", generator.generatePublicKeyRing(), generator.generateSecretKeyRing())
        }

        val pairs = repository.getKeys()
        assertEquals(3, pairs.size)
        for (pair in pairs) {
            assertTrue(pair.hasPublicKeyFile)
            assertTrue(pair.canSign)
            val public = pair.publicKey.subKeys.single { it.algorithm == "ML-KEM-768+X25519" }
            val secret = assertNotNull(pair.secretKey).subKeys.single { it.fingerprint == public.fingerprint }
            assertEquals(public.algorithm, secret.algorithm)
            assertEquals(35, public.algorithm.toAlgorithm())
        }
    }

    private fun saveWithMlKemSubkey(name: String, public: PGPPublicKeyRing, secret: PGPSecretKeyRing): PGPPublicKey {
        val generator = BcPGPKeyPairGeneratorProvider().get(4, Date())
        val primary = PGPKeyPair(public.publicKey, PgpKeys.getPrivateKey(secret.secretKey, "test-password"))
        val flags = PGPSignatureSubpacketGenerator()
        flags.setKeyFlags(false, KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE)
        val subkey = PGPSecretKey(
            primary,
            generator.generateMLKEM768X25519KeyPair(),
            BcPGPDigestCalculatorProvider()[HashAlgorithmTags.SHA1],
            flags.generate(),
            null,
            BcPGPContentSignerBuilder(public.publicKey.algorithm, HashAlgorithmTags.SHA512),
            PgpKeys.createSecretKeyEncryptor("test-password".toCharArray(), s2kCount = 0x60),
        )
        PgpKeys.saveSecretKeyRingToFile(
            PGPSecretKeyRing.insertSecretKey(secret, subkey), File(pgpUserDir, "${name}_secret_ring.asc").path,
        )
        PgpKeys.savePublicKeyRingToFile(
            PGPPublicKeyRing.insertPublicKey(public, subkey.publicKey), File(pgpUserDir, "${name}_public_ring.asc").path,
        )
        return subkey.publicKey
    }

    private fun assertRecipient(message: String, expected: PGPPublicKey) {
        PGPUtil.getDecoderStream(message.byteInputStream()).use { input ->
            val recipients = PGPEncryptedDataList(input)
            assertEquals(1, recipients.size())
            val packet = assertIs<PGPPublicKeyEncryptedData>(recipients[0])
            assertEquals(expected.algorithm, packet.algorithm)
            assertEquals(expected.keyID, packet.keyIdentifier.keyId)
        }
    }

    private suspend fun encryptTo(recipient: PgpKeyRef): String =
        assertIs<Outcome.Success<String>>(repository.encryptPgpMessage("message", recipient)).value

    private suspend fun assertMlKemRoundTrip(added: PGPPublicKey, password: String = "test-password") {
        val pair = repository.getKeys().single()
        val secret = assertNotNull(pair.secretKey)
        assertEquals(35, added.algorithm)
        val encrypted = encryptTo(PgpKeyRef(pair.publicKey.path, pair.publicKey.fingerprint))
        assertRecipient(encrypted, added)
        val opened = repository.decryptPgpMessage(encrypted, PgpKeyRef(secret.path, secret.fingerprint), password)
        assertEquals("message", assertIs<Outcome.Success<PgpDecryption>>(opened).value.output)
    }

    @Test
    fun changeKeyPassword_reprotectsTheMlKemSecretAndKeepsOldMessagesReadable() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val before = publicRingFile.readBytes()
        val encrypted = encryptTo(publicRingFile.ref(publicRing.publicKey))
        assertRecipient(encrypted, added)
        val secret = secretRingFile.ref(publicRing.publicKey)
        val pair = repository.getKeys().single()

        assertIs<Outcome.Success<Unit>>(repository.changeKeyPassword(pair, "test-password", "new-password"))
        assertContentEquals(before, publicRingFile.readBytes())
        val denied = repository.decryptPgpMessage(encrypted, secret, "test-password")
        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(denied).cause)
        val opened = repository.decryptPgpMessage(encrypted, secret, "new-password")
        assertEquals("message", assertIs<Outcome.Success<PgpDecryption>>(opened).value.output)
        assertMlKemRoundTrip(added, "new-password")
    }

    @Test
    fun modifyUserId_keepsMlKemUsableThroughAddRevokeAndRemove() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val id = UserId("Second", "second@example.com", isRevoked = false)
        for (action in listOf(UserIdAction.ADD, UserIdAction.REVOKE, UserIdAction.REMOVE)) {
            val pair = repository.getKeys().single()
            assertIs<Outcome.Success<Unit>>(repository.modifyUserId(pair, "test-password", id, action))
            val public = PgpKeys.loadPublicKeyRing(publicRingFile.path).publicKey
            val secret = PgpKeys.loadSecretKeyRing(secretRingFile.path).publicKey
            for (primary in listOf(public, secret)) {
                val names = primary.userIDs.asSequence().toList()
                assertEquals(if (action == UserIdAction.REMOVE) 0 else 1, names.count { it == id.wireForm() })
                if (action != UserIdAction.REMOVE) {
                    val signature = primary.getSignaturesForID(id.wireForm()).asSequence().single {
                        if (action == UserIdAction.ADD) it.isCertification()
                        else it.signatureType == PGPSignature.CERTIFICATION_REVOCATION
                    }
                    signature.init(BcPGPContentVerifierBuilderProvider(), primary)
                    assertTrue(signature.verifyCertification(id.wireForm(), primary))
                }
            }
            assertMlKemRoundTrip(added)
        }
    }

    @Test
    fun addSubKey_keepsMlKemPreferredThroughRsaAdditionRevocationAndRemoval() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        addRsaEncryptionSubkey()
        val pair = repository.getKeys().single()
        val rsa = pair.publicKey.subKeys.single { it.algorithm == "RSA" }
        assertTrue(assertNotNull(pair.secretKey).subKeys.any { it.fingerprint == rsa.fingerprint })
        assertMlKemRoundTrip(added)

        assertIs<Outcome.Success<Unit>>(
            repository.modifySubKey(pair, "test-password", rsa.keyId.toString(), SubKeyAction.REVOKE),
        )
        val revoked = repository.getKeys().single()
        assertTrue(revoked.publicKey.subKeys.single { it.fingerprint == rsa.fingerprint }.isRevoked)
        assertMlKemRoundTrip(added)
        assertIs<Outcome.Success<Unit>>(
            repository.modifySubKey(revoked, "test-password", rsa.keyId.toString(), SubKeyAction.REMOVE),
        )
        val updated = repository.getKeys().single()
        assertTrue(updated.publicKey.subKeys.none { it.fingerprint == rsa.fingerprint })
        assertTrue(assertNotNull(updated.secretKey).subKeys.none { it.fingerprint == rsa.fingerprint })
        assertMlKemRoundTrip(added)
    }

    @Test
    fun modifySubKey_revokesMlKemOnBothRingsButStillOpensEarlierMessages() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val recipient = publicRingFile.ref(publicRing.publicKey)
        val encrypted = encryptTo(recipient)
        assertRecipient(encrypted, added)
        val pair = repository.getKeys().single()
        assertIs<Outcome.Success<Unit>>(
            repository.modifySubKey(pair, "test-password", added.keyID.toString(), SubKeyAction.REVOKE),
        )
        val public = PgpKeys.loadPublicKeyRing(publicRingFile.path)
        val secret = PgpKeys.loadSecretKeyRing(secretRingFile.path)
        for (ring in listOf(public, secret.toCertificate())) {
            val key = assertNotNull(ring.getPublicKey(added.fingerprint))
            val revocation = key.getSignaturesOfType(PGPSignature.SUBKEY_REVOCATION).asSequence().single()
            revocation.init(BcPGPContentVerifierBuilderProvider(), ring.publicKey)
            assertTrue(revocation.verifyCertification(ring.publicKey, key))
        }
        assertRecipient(encryptTo(recipient), originalSubkey().publicKey)
        val opened = repository.decryptPgpMessage(encrypted, secretRingFile.ref(publicRing.publicKey), "test-password")
        assertEquals("message", assertIs<Outcome.Success<PgpDecryption>>(opened).value.output)
    }

    @Test
    fun modifySubKey_removesMlKemEvenWhenAnotherPublicCopyStillAdvertisesIt() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val stale = publicRingFile.copyTo(File(pgpUserDir, "zzz_public.asc"))
        val recipient = publicRingFile.ref(publicRing.publicKey)
        val encrypted = encryptTo(recipient)
        assertRecipient(encrypted, added)
        val pair = repository.getKeys().single()
        assertIs<Outcome.Success<Unit>>(
            repository.modifySubKey(pair, "test-password", added.keyID.toString(), SubKeyAction.REMOVE),
        )
        assertNull(PgpKeys.loadPublicKeyRing(publicRingFile.path).getPublicKey(added.fingerprint))
        assertNull(PgpKeys.loadSecretKeyRing(secretRingFile.path).getSecretKey(added.fingerprint))
        assertNotNull(PgpKeys.loadPublicKeyRing(stale.path).getPublicKey(added.fingerprint))
        assertRecipient(encryptTo(recipient), originalSubkey().publicKey)
        val denied = repository.decryptPgpMessage(encrypted, secretRingFile.ref(publicRing.publicKey), "test-password")
        assertEquals(PgpFailure.NotEncryptedToKey, assertIs<Outcome.Error>(denied).cause)
    }

    @Test
    fun getSecretKeyPath_restoresTheMlKemSubkeyWithItsExportedCertificate() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val old = File(pgpUserDir, "aaa_old.gpg").apply { writeBytes(secretRing.encoded) }
        val public = exportPublicRing()
        assertNotNull(assertOnlyPublicRing(public.readBytes()).getPublicKey(added.fingerprint))
        val secret = exportSecretRing().copyTo(File(localDir, "backup.asc"))
        val encrypted = encryptTo(public.ref(publicRing.publicKey))
        assertRecipient(encrypted, added)
        val missing = repository.decryptPgpMessage(encrypted, old.ref(publicRing.publicKey), "test-password")
        assertEquals(PgpFailure.NotEncryptedToKey, assertIs<Outcome.Error>(missing).cause)
        check(old.delete())
        removeFixtureFiles()

        assertIs<Outcome.Success<Unit>>(repository.importPgpFile(public.path))
        assertNull(repository.getKeys().single().secretKey)
        assertIs<Outcome.Success<Unit>>(repository.importPgpFile(secret.path))
        val restored = assertNotNull(repository.getKeys().single().secretKey)
        val opened = repository.decryptPgpMessage(encrypted, PgpKeyRef(restored.path, restored.fingerprint), "test-password")
        assertEquals("message", assertIs<Outcome.Success<PgpDecryption>>(opened).value.output)
        assertMlKemRoundTrip(added)
    }

    @Test
    fun getSecretKeyPath_refusesAnUnprotectedMlKemSecret() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val ring = PgpKeys.loadSecretKeyRing(secretRingFile.path)
        val decryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider())
            .build("test-password".toCharArray())
        val unprotected = PGPSecretKey.copyWithNewPassword(ring.getSecretKey(added.fingerprint), decryptor, null)
        PgpKeys.saveSecretKeyRingToFile(PGPSecretKeyRing.insertSecretKey(ring, unprotected), secretRingFile.path)
        val stored = PgpKeys.loadSecretKeyRing(secretRingFile.path)
        assertEquals(SecretKeyPacket.USAGE_NONE, stored.getSecretKey(added.fingerprint).s2KUsage)
        val result = repository.getSecretKeyPath(publicRing.publicKey.keyID, "test-password")
        assertEquals(PgpFailure.ExportPrivateKeyFailure, assertIs<Outcome.Error>(result).cause)
    }

    @Test
    fun deletePgpKey_removesBothFilesOfAnMlKemKey() = runBlocking {
        saveWithMlKemSubkey("key", publicRing, secretRing)
        assertKeyFilesDeleted("deletion must recognize both rings with an ML-KEM subkey")
        assertTrue(repository.getKeys().isEmpty())
    }

    @Test
    fun pushAndPullPgpKeys_preserveMlKemPacketsAndUsability() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val peer = TrustedDevice("peer", "AA:BB", "127.0.0.1")
        val public = publicRingFile.readBytes()
        val secret = secretRingFile.readBytes()
        assertIs<Outcome.Success<Unit>>(repository.pushPgpKeys(peer))
        userPreferences.userName = "bob"
        assertIs<Outcome.Success<Unit>>(repository.pullPgpKeys(peer))
        val destination = File(localDir, "pgp/bob")
        assertContentEquals(public, File(destination, publicRingFile.name).readBytes())
        assertContentEquals(secret, File(destination, secretRingFile.name).readBytes())
        assertMlKemRoundTrip(added)
    }

    @Test
    fun encryptPgpMessage_onlyTheAddedMlKemSubkeyCanDecryptOnEachPrimaryFamily() = runBlocking {
        for ((algorithm, length) in listOf(EDDSA to 256, RSA to 3072, ECDSA to 384)) {
            val generator = PgpKeys.createPgpKeyRingGenerator(
                userId = "$algorithm <user@example.com>",
                algorithm = algorithm,
                length = length,
                expirationInSeconds = 0,
                password = "test-password",
                s2kCount = 0x60,
            )
            val public = generator.generatePublicKeyRing()
            val secret = generator.generateSecretKeyRing()
            val classical = File(localDir, "classical.gpg").apply { writeBytes(secret.encoded) }
            val added = saveWithMlKemSubkey("key", public, secret)
            assertEquals(35, added.algorithm)
            val encrypted = encryptTo(publicRingFile.ref(public.publicKey))
            assertRecipient(encrypted, added)
            val missing = repository.decryptPgpMessage(encrypted, classical.ref(public.publicKey), "test-password")
            assertEquals(PgpFailure.NotEncryptedToKey, assertIs<Outcome.Error>(missing).cause)
            val opened = repository.decryptPgpMessage(encrypted, secretRingFile.ref(public.publicKey), "test-password")
            assertEquals("message", assertIs<Outcome.Success<PgpDecryption>>(opened).value.output)
        }
    }

    @Test
    fun encryption_waitsForTheSecretRingDisplacedBySyncBeforeChoosingASubkey() = runBlocking {
        val incoming = File(localDir, "incoming").apply { mkdirs() }
        secretRingFile.copyTo(File(incoming, secretRingFile.name))
        val bundle = DirectoryBundler.bundle(incoming)
        saveWithMlKemSubkey("key", publicRing, secretRing)
        val recipient = publicRingFile.ref(publicRing.publicKey)
        val displaced = CountDownLatch(1)
        val selecting = CountDownLatch(1)
        val finished = CountDownLatch(1)
        userPreferences.onRead = { selecting.countDown() }
        val installer = Executors.newSingleThreadExecutor()
        try {
            val installed = installer.submit {
                ArtifactDirectoryLock.withLock(pgpUserDir) {
                    DirectoryBundler.unbundleLocked(bundle, pgpUserDir, emptySet(), 1, 1_000_000, replace = { from, to ->
                        check(!secretRingFile.exists())
                        displaced.countDown()
                        check(selecting.await(10, TimeUnit.SECONDS))
                        // A reader without the lock can finish while the account looks like a contact.
                        finished.await(1, TimeUnit.SECONDS)
                        DurableFiles.replace(from, to)
                    })
                }
            }
            assertTrue(displaced.await(10, TimeUnit.SECONDS))
            val encrypted = encryptTo(recipient)
            finished.countDown()
            installed.get(10, TimeUnit.SECONDS)

            val opened = repository.decryptPgpMessage(encrypted, secretRingFile.ref(publicRing.publicKey), "test-password")
            assertEquals("message", assertIs<Outcome.Success<PgpDecryption>>(opened).value.output)
            assertRecipient(encrypted, originalSubkey().publicKey)
        } finally {
            installer.shutdownNow()
        }
    }

    @Test
    fun encryption_reentersTheCallersArtifactLock() {
        ArtifactDirectoryLock.withLock(pgpUserDir) {
            val encrypted = runBlocking { encryptTo(publicRingFile.ref(publicRing.publicKey)) }
            assertRecipient(encrypted, originalSubkey().publicKey)
        }
    }

    @Test
    fun signAndEncryptFile_releasesTheLockAndUsesBothSelectedFilesFromTheSnapshot() = runBlocking {
        val platform = FakePlatform(localDir)
        val repo = LocalPgpRepository(
            platform, DefaultContextFacade(), PgpClient(), userPreferences, FakeTransferService(), pgpPreferences,
        )
        val plain = File(localDir, "message.txt").apply { writeText("message") }
        val recipient = publicRingFile.ref(publicRing.publicKey)
        val signer = secretRingFile.ref(publicRing.publicKey)
        platform.beforeOutput = {
            assertFalse(artifactLockIsHeld(File(pgpUserDir.parentFile, "alice.lock")))
            removeFixtureFiles()
        }

        val result = repo.signAndEncryptFile(plain.path, recipient, signer, "test-password")
        assertFalse(secretRingFile.exists())
        assertRecipient(File(assertIs<Outcome.Success<String>>(result).value).readText(), originalSubkey().publicKey)
    }

    @Test
    fun encryption_usesALaterPublicCopyForTextFilesAndSignedMessagesWithoutChangingEitherCopy() = runBlocking {
        val old = publicRingFile.copyTo(File(pgpUserDir, "aaa_old.asc"))
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val before = old.readBytes()
        val updated = publicRingFile.readBytes()
        val pair = repository.getKeys().single()
        assertEquals(old.path, pair.publicKey.path)
        val recipient = old.ref(publicRing.publicKey)
        val signer = secretRingFile.ref(publicRing.publicKey)
        val plain = File(localDir, "message.txt").apply { writeText("message") }

        assertRecipient(encryptTo(recipient), added)
        val file = assertIs<Outcome.Success<String>>(repository.encryptPgpFile(plain.path, recipient)).value
        assertRecipient(File(file).readText(), added)
        val signed = repository.signAndEncrypt("message", recipient, signer, "test-password")
        assertRecipient(assertIs<Outcome.Success<String>>(signed).value, added)
        val signedFile = repository.signAndEncryptFile(plain.path, recipient, signer, "test-password")
        assertRecipient(File(assertIs<Outcome.Success<String>>(signedFile).value).readText(), added)
        assertContentEquals(before, old.readBytes())
        assertContentEquals(updated, publicRingFile.readBytes())
    }

    @Test
    fun encryptPgpMessage_usesAContactsMlKemRingAfterAnUnrelatedSecretRing() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val contact = PgpKeys.loadPublicKeyRing(publicRingFile.path)
        removeFixtureFiles()
        val combined = importCombinedRings(otherKeyForDeletion().generateSecretKeyRing().encoded + contact.encoded)

        assertRecipient(encryptTo(combined), added)
        val selected = PgpClient().encryptPgpMessage("message", combined)
        assertRecipient(assertIs<Outcome.Success<String>>(selected).value, added)

        val older = File(localDir, "older.gpg").apply { writeBytes(publicRing.encoded) }
        assertIs<Outcome.Success<Unit>>(repository.importPgpFile(older.path))
        assertRecipient(encryptTo(File(pgpUserDir, older.name).ref(contact.publicKey)), added)
    }

    @Test
    fun encryptPgpMessage_usesMyCombinedMlKemRingOnlyWhenTheSecretHalfHasTheSubkey() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val public = PgpKeys.loadPublicKeyRing(publicRingFile.path)
        val secret = PgpKeys.loadSecretKeyRing(secretRingFile.path)
        removeFixtureFiles()

        val missing = importCombinedRings(public.encoded + secretRing.encoded)
        assertRecipient(encryptTo(missing), originalSubkey().publicKey)
        val unpublished = importCombinedRings(publicRing.encoded + secret.encoded)
        assertRecipient(encryptTo(unpublished), originalSubkey().publicKey)
        val complete = importCombinedRings(public.encoded + secret.encoded)
        assertRecipient(encryptTo(complete), added)
    }

    private suspend fun importCombinedRings(bytes: ByteArray): PgpKeyRef {
        val incoming = File(localDir, "combined.gpg").apply { writeBytes(bytes) }
        assertIs<Outcome.Success<Unit>>(repository.importPgpFile(incoming.path))
        val listed = repository.getKeys().single { it.publicKey.keyId == publicRing.publicKey.keyID }
        return PgpKeyRef(listed.publicKey.path, listed.publicKey.fingerprint)
    }

    @Test
    fun encryption_usesTheLastSecretFileAndRequiresANonEmptyMatchingSubkey() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val recipient = publicRingFile.ref(publicRing.publicKey)
        val old = File(pgpUserDir, "zzz_old.gpg").apply { writeBytes(secretRing.encoded) }
        assertEquals(old.path, assertNotNull(repository.getKeys().single().secretKey).path)
        assertRecipient(encryptTo(recipient), originalSubkey().publicKey)

        val stub = PGPSecretKey(
            SecretSubkeyPacket(
                added.publicKeyPacket, SymmetricKeyAlgorithmTags.NULL, SecretKeyPacket.USAGE_SHA1,
                S2K.gnuDummyS2K(S2K.GNUDummyParams.noPrivateKey()), null, null,
            ),
            added,
        )
        old.writeBytes(PGPSecretKeyRing.insertSecretKey(secretRing, stub).encoded)
        assertTrue(PgpKeys.loadSecretKeyRing(old.path).getSecretKey(added.fingerprint).isPrivateKeyEmpty)
        assertRecipient(encryptTo(recipient), originalSubkey().publicKey)
        old.copyTo(File(pgpUserDir, "aaa_old.gpg"))
        check(old.delete())
        assertRecipient(encryptTo(recipient), added)

        saveWithMlKemSubkey("zzz", publicRing, secretRing)
        check(File(pgpUserDir, "zzz_public_ring.asc").delete())
        assertRecipient(encryptTo(recipient), originalSubkey().publicKey)
    }

    @Test
    fun encryption_refusesAStaleMlKemRecipientWhenItsSecretPrimaryIsDamaged() = runBlocking {
        saveWithMlKemSubkey("key", publicRing, secretRing)
        publicRingFile.copyTo(File(pgpUserDir, "stale.asc"))
        publicRingFile.writeBytes(publicRing.encoded)
        secretRingFile.writeBytes(damagedSecretPrimary(secretRing))
        val recipient = publicRingFile.ref(publicRing.publicKey)
        val sender = otherKeyForDeletion().generateSecretKeyRing()
        val senderFile = File(pgpUserDir, "sender.gpg").apply { writeBytes(sender.encoded) }
        val signer = senderFile.ref(sender.publicKey)
        val plain = File(localDir, "message.txt").apply { writeText("message") }

        assertEncryptionRefused(repository.encryptPgpMessage("message", recipient), secretRingFile)
        assertEncryptionRefused(repository.encryptPgpFile(plain.path, recipient), secretRingFile)
        assertEncryptionRefused(repository.signAndEncrypt("message", recipient, signer, "other-password"), secretRingFile)
        assertEncryptionRefused(repository.signAndEncryptFile(plain.path, recipient, signer, "other-password"), secretRingFile)
        assertTrue(File(localDir, Platform.CRYPT_OUTPUT_DIR).listFiles().isNullOrEmpty())
        assertEquals("message", plain.readText())
    }

    private fun damagedSecretPrimary(ring: PGPSecretKeyRing): ByteArray {
        val primary = BCPGInputStream.wrap(ring.encoded.inputStream()).readPacket() as SecretKeyPacket
        val body = primary.encodedContents
        // Break the S2K while leaving the public fingerprint readable.
        body[primary.publicKeyPacket.encodedContents.size + 2] = 99
        return keyPacket(PacketTags.SECRET_KEY, body)
    }

    private fun assertEncryptionRefused(result: Outcome<String>, file: File) {
        val error = assertIs<Outcome.Error>(result)
        assertEquals(PgpFailure.EncryptFailure, error.cause)
        assertEquals(
            "Could not read ${file.name}. It may hold the secret key of this recipient, so nothing was encrypted.",
            error.message,
        )
    }

    @Test
    fun encryption_checksForAnUnidentifiedSecretAfterAPublicCertificateOnlyWhenMlKemIsUsable() = runBlocking {
        val recipient = publicRingFile.ref(publicRing.publicKey)
        val damaged = File(pgpUserDir, "zzz_backup.asc")
        damaged.writeText(publicRingFile.readText() + "\n" + damagedPrivateArmor)
        check(secretRingFile.delete())
        assertRecipient(encryptTo(recipient), originalSubkey().publicKey)

        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        assertRecipient(encryptTo(recipient), added)
        val complete = secretRingFile.readBytes()
        check(secretRingFile.delete())
        assertEncryptionRefused(repository.encryptPgpMessage("message", recipient), damaged)

        secretRingFile.writeBytes(complete)
        val pair = repository.getKeys().single()
        assertIs<Outcome.Success<Unit>>(
            repository.modifySubKey(pair, "test-password", added.keyID.toString(), SubKeyAction.REVOKE),
        )
        check(secretRingFile.delete())
        assertRecipient(encryptTo(recipient), originalSubkey().publicKey)
    }

    @Test
    fun encryption_ignoresDamageToAnotherSecretButRefusesAnUnidentifiedSecret() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val recipient = publicRingFile.ref(publicRing.publicKey)
        secretRingFile.writeBytes(damagedSecretPrimary(otherKeyForDeletion().generateSecretKeyRing()))
        assertRecipient(encryptTo(recipient), added)

        secretRingFile.writeText(damagedPrivateArmor)
        assertEncryptionRefused(repository.encryptPgpMessage("message", recipient), secretRingFile)
        File(pgpUserDir, "readable.gpg").writeBytes(secretRing.encoded)
        assertRecipient(encryptTo(recipient), originalSubkey().publicKey)
    }

    @Test
    fun encryption_refusesMlKemWhenAnAccountFileCannotBeRead() = runBlocking {
        saveWithMlKemSubkey("key", publicRing, secretRing)
        val recipient = publicRingFile.ref(publicRing.publicKey)
        secretRingFile.writeBytes(secretRing.encoded)
        try {
            if (!secretRingFile.setReadable(false, false) || secretRingFile.canRead()) return@runBlocking
            assertEncryptionRefused(repository.encryptPgpMessage("message", recipient), secretRingFile)
        } finally {
            secretRingFile.setReadable(true, true)
        }
    }

    @Test
    fun encryption_refusesOnlyMlKemWhenTheSelectedFileIsReadableButTheKeyFolderCannotBeListed() = runBlocking {
        val classical = publicRingFile.copyTo(File(pgpUserDir, "classical.asc"))
        saveWithMlKemSubkey("key", publicRing, secretRing)
        secretRingFile.writeBytes(secretRing.encoded)
        val recipient = publicRingFile.ref(publicRing.publicKey)
        val published = publicRingFile.readBytes()
        try {
            // Keep directory traversal so the selected files can still be opened by name.
            if (!pgpUserDir.setReadable(false, false) || pgpUserDir.listFiles() != null) return@runBlocking
            assertContentEquals(published, publicRingFile.readBytes())
            val error = assertIs<Outcome.Error>(repository.encryptPgpMessage("message", recipient))
            assertEquals(PgpFailure.EncryptFailure, error.cause)
            assertEquals(
                "Could not read the PGP key folder. It may hold the secret key of this recipient, so nothing was encrypted.",
                error.message,
            )
            assertRecipient(encryptTo(classical.ref(publicRing.publicKey)), originalSubkey().publicKey)
        } finally {
            pgpUserDir.setReadable(true, true)
        }
    }

    @Test
    fun encryption_refusesAStaleMlKemSubkeyWhenTheSecretRingFileIsEmpty() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        publicRingFile.copyTo(File(pgpUserDir, "zzz_public.asc"))
        val recipient = publicRingFile.ref(publicRing.publicKey)
        val pair = repository.getKeys().single()
        assertIs<Outcome.Success<Unit>>(
            repository.modifySubKey(pair, "test-password", added.keyID.toString(), SubKeyAction.REMOVE),
        )
        assertRecipient(encryptTo(recipient), originalSubkey().publicKey)
        secretRingFile.writeText("")

        assertEncryptionRefused(repository.encryptPgpMessage("message", recipient), secretRingFile)
    }

    @Test
    fun encryption_andPrivateExportIgnoreUnrelatedEmptyFiles() = runBlocking {
        val empty = File(pgpUserDir, "empty.asc").apply { writeText("") }
        File(pgpUserDir, "empty_public_ring.asc").writeText("")
        assertTrue(privateExport().unreadableFiles.isEmpty())

        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        check(secretRingFile.delete())
        val recipient = publicRingFile.ref(publicRing.publicKey)
        assertRecipient(encryptTo(recipient), added)

        empty.copyTo(secretRingFile)
        assertEncryptionRefused(repository.encryptPgpMessage("message", recipient), secretRingFile)
    }

    @Test
    fun encryption_neverPublishesASubkeyFromASecretFileOrReusesARemovedSecret() = runBlocking {
        val added = saveWithMlKemSubkey("key", publicRing, secretRing)
        val recipient = publicRingFile.ref(publicRing.publicKey)
        val published = publicRingFile.readBytes()
        publicRingFile.writeBytes(publicRing.encoded)
        assertRecipient(encryptTo(recipient), originalSubkey().publicKey)
        assertRecipient(encryptTo(secretRingFile.ref(publicRing.publicKey)), originalSubkey().publicKey)

        File(pgpUserDir, "zzz_public.asc").writeBytes(published)
        assertRecipient(encryptTo(recipient), added)
        secretRingFile.writeBytes(secretRing.encoded)
        assertRecipient(encryptTo(recipient), originalSubkey().publicKey)
        check(secretRingFile.delete())
        assertRecipient(encryptTo(recipient), added)
    }

    @Test
    fun encryption_doesNotBorrowClassicalSubkeysOrMlKemFromAnotherPrimary() = runBlocking {
        saveWithMlKemSubkey("key", publicRing, secretRing)
        val other = otherKeyForDeletion()
        val foreign = other.generatePublicKeyRing()
        val bare = File(pgpUserDir, "aaa_primary.gpg").apply { writeBytes(foreign.publicKey.encoded) }
        File(pgpUserDir, "other.gpg").writeBytes(foreign.encoded)
        val outcome = repository.encryptPgpMessage("message", bare.ref(foreign.publicKey))
        assertEquals(PgpFailure.EncryptFailure, assertIs<Outcome.Error>(outcome).cause)
    }

    @Test
    fun getKeys_publicEntryPathAlwaysPointsAtThePublicRingFile() = runBlocking {
        val pair = repository.getKeys().single()

        assertEquals(PgpKeyType.Public, pair.publicKey.type)
        assertEquals(publicRingFile.absolutePath, pair.publicKey.path)
        assertEquals(secretRingFile.absolutePath, requireNotNull(pair.secretKey).path)
    }

    @Test
    fun getKeys_neverListsAVersionSyncDisplaced() = runBlocking {
        // Plan obligation 5, pinned from the listing's side. What it actually catches is a preserved
        // copy landing DIRECTLY in the keys directory; a copy in a subdirectory of it would pass,
        // because this listing is flat and cannot see into one. That is not a gap in the test — the
        // sibling placement exists to keep the store out of `bundle()`, which does recurse, and that
        // is pinned separately in the bundler's own tests.
        //
        // The planted copy is a real, parseable secret ring for a DIFFERENT key, and both halves of
        // that matter: a corrupt file would be dropped by the parse filter, and a second copy of the
        // same key would be merged away by the listing's dedup. Either would pass without proving
        // anything. Both mistakes were made here before this comment was written.
        // A DIFFERENT key, not another copy of this one. The listing dedups by key id, so planting
        // the same ring would merge into the existing pair and this would pass no matter where the
        // store lives — which is exactly what the first version of this test did.
        val otherGenerator = PgpKeys.createPgpKeyRingGenerator(
            userId = "Displaced User <displaced@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "test-password",
        )
        val store = DirectoryBundler.conflictStore(pgpUserDir).apply { mkdirs() }
        val displaced = File(store, "${"0".repeat(32)}-key_secret_ring.asc")
        PgpKeys.saveSecretKeyRingToFile(otherGenerator.generateSecretKeyRing(), displaced.absolutePath)
        check(displaced.isFile && displaced.length() > 0) { "fixture must be a real ring on disk" }

        val pairs = repository.getKeys()

        assertEquals(1, pairs.size, "the displaced copy must not appear as a key")
        assertEquals(secretRingFile.absolutePath, requireNotNull(pairs.single().secretKey).path)
    }

    @Test
    fun getKeys_skipsFilesThatDoNotParseAsKeyRings() = runBlocking {
        // Sorts before both ring files, so it is processed first.
        File(pgpUserDir, "aaa_corrupt.asc").writeText(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nnot base64 at all!!!\n-----END PGP PUBLIC KEY BLOCK-----\n",
        )

        val pairs = repository.getKeys()

        assertEquals(publicRingFile.absolutePath, pairs.single().publicKey.path)
    }

    @Test
    fun importPgpFile_refusesAFileThatIsNotAKeyRingInsteadOfCopyingIt() = runBlocking {
        val notAKey = File(localDir, "holiday.png").apply { writeBytes(ByteArray(64) { it.toByte() }) }

        val outcome = repository.importPgpFile(notAKey.absolutePath)

        assertEquals(PgpFailure.ImportKeyFailure, assertIs<Outcome.Error>(outcome).cause)
        // The old implementation was a bare Files.copy, so this file used to land in the key
        // directory and report success.
        assertFalse(File(pgpUserDir, "holiday.png").exists())
    }

    @Test
    fun importPgpFile_refusesAKeyWhoseAlgorithmThisBuildCannotRead() = runBlocking {
        val future = File(localDir, "future_key.asc").apply {
            writeBytes(binaryRingWithUnknownSubkey())
        }

        val outcome = repository.importPgpFile(future.absolutePath)

        val cause = assertIs<PgpFailure.UnsupportedKeyAlgorithm>(assertIs<Outcome.Error>(outcome).cause)
        assertEquals(UNKNOWN_ALGORITHM_ID, cause.algorithmId)
        assertFalse(File(pgpUserDir, "future_key.asc").exists())
    }

    @Test
    fun importPgpFile_stillAcceptsARealKeyRing() = runBlocking {
        val exported = File(localDir, "friend_public.asc").apply { writeBytes(publicRingFile.readBytes()) }

        val outcome = repository.importPgpFile(exported.absolutePath)

        assertIs<Outcome.Success<Unit>>(outcome)
        assertTrue(File(pgpUserDir, "friend_public.asc").exists())
    }

    @Test
    fun importPgpFile_refusesASecondArmoredBlockWithoutDisplacingAnyKeys() = runBlocking {
        val before = pgpUserDir.listFiles()!!.associate { it.name to it.readBytes() }
        val incoming = File(localDir, publicRingFile.name).apply {
            writeBytes(publicRingFile.readBytes() + secretRingFile.readBytes())
        }

        val outcome = repository.importPgpFile(incoming.absolutePath)

        assertEquals(PgpFailure.ImportKeyFailure, assertIs<Outcome.Error>(outcome).cause)
        assertEquals(before.keys, pgpUserDir.list()!!.toSet())
        before.forEach { (name, bytes) ->
            assertTrue(File(pgpUserDir, name).readBytes().contentEquals(bytes))
        }
        assertTrue(DirectoryBundler.preservedCopies(pgpUserDir).isEmpty())
    }

    @Test
    fun importPgpFile_refusesTextAfterTheArmoredBlock() = runBlocking {
        val incoming = File(localDir, "incoming.asc").apply {
            writeText(publicRingFile.readText() + "\ntrailing text\n")
        }

        val outcome = repository.importPgpFile(incoming.absolutePath)

        assertEquals(PgpFailure.ImportKeyFailure, assertIs<Outcome.Error>(outcome).cause)
        assertFalse(File(pgpUserDir, incoming.name).exists())
    }

    private suspend fun assertRefusesArmorTail(armor: String) {
        val incoming = File(localDir, publicRingFile.name).apply { writeText(armor) }
        PGPUtil.getDecoderStream(incoming.inputStream()).use { input ->
            val first = PGPObjectFactory(input, BcKeyFingerprintCalculator()).nextObject()
            val key = assertIs<PGPPublicKeyRing>(first).publicKey
            assertTrue(key.fingerprint.contentEquals(publicRing.publicKey.fingerprint))
        }
        val before = pgpUserDir.listFiles()!!.associate { it.name to it.readBytes() }

        val outcome = repository.importPgpFile(incoming.absolutePath)

        val error = assertIs<Outcome.Error>(outcome)
        assertEquals(PgpFailure.ImportKeyFailure, error.cause)
        assertEquals("that file holds more after its first key block; import each block as its own file", error.message)
        assertEquals(before.keys, pgpUserDir.list()!!.toSet())
        before.forEach { (name, bytes) ->
            assertTrue(File(pgpUserDir, name).readBytes().contentEquals(bytes))
        }
        assertTrue(DirectoryBundler.preservedCopies(pgpUserDir).isEmpty())
    }

    @Test
    fun importPgpFile_refusesTextOnTheArmorFooterLine() = runBlocking {
        val footer = "-----END PGP PUBLIC KEY BLOCK-----"
        val armor = publicRingFile.readText().replace(footer, "${footer}trailing")

        assertRefusesArmorTail(armor)
    }

    @Test
    fun importPgpFile_refusesASecondBlockAfterAnIndentedFooter() = runBlocking {
        // BC skips an indented BEGIN entirely. Keep it flush left so the first ring is
        // actually decoded, then hide its footer from a column-zero check.
        val first = publicRingFile.readText().replace("-----END PGP ", "\t-----END PGP ")

        assertRefusesArmorTail(first + secretRingFile.readText())
    }

    @Test
    fun importPgpFile_refusesASecondBlockAfterABareDashFooter() = runBlocking {
        val first = publicRingFile.readText().replace("-----END PGP PUBLIC KEY BLOCK-----", "-")

        assertRefusesArmorTail(first + secretRingFile.readText())
    }

    @Test
    fun importPgpFile_refusesASecondBlockAfterANonstandardHeader() = runBlocking {
        val first = publicRingFile.readText().replace("-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----BEGIN KEY-----")

        assertRefusesArmorTail(first + secretRingFile.readText())
    }

    @Test
    fun importPgpFile_refusesASecondBlockAfterAFormFeedIndentedFooter() = runBlocking {
        val first = publicRingFile.readText().replace("-----END PGP ", "\u000C-----END PGP ")

        assertRefusesArmorTail(first + secretRingFile.readText())
    }

    private suspend fun assertImportsUnchanged(bytes: ByteArray) {
        val incoming = File(localDir, "incoming.asc").apply { writeBytes(bytes) }

        assertIs<Outcome.Success<Unit>>(repository.importPgpFile(incoming.absolutePath))
        assertTrue(File(pgpUserDir, incoming.name).readBytes().contentEquals(bytes))
    }

    @Test
    fun importPgpFile_acceptsOneArmoredBlockWithTrailingWhitespace() = runBlocking {
        assertImportsUnchanged(publicRingFile.readBytes() + " \t\r\n".toByteArray())
    }

    @Test
    fun importPgpFile_acceptsOneArmoredBlockWithCrlfLineEndings() = runBlocking {
        val armor = publicRingFile.readText().trimEnd('\r', '\n').lines().joinToString("\r\n", postfix = "\r\n")
        assertTrue(armor.endsWith("-----END PGP PUBLIC KEY BLOCK-----\r\n"))
        val bytes = armor.toByteArray()
        PGPUtil.getDecoderStream(bytes.inputStream()).use { input ->
            val ring = PGPObjectFactory(input, BcKeyFingerprintCalculator()).nextObject()
            val key = assertIs<PGPPublicKeyRing>(ring).publicKey
            assertTrue(key.fingerprint.contentEquals(publicRing.publicKey.fingerprint))
        }

        assertImportsUnchanged(bytes)
    }

    @Test
    fun importPgpFile_acceptsABinaryRing() = runBlocking {
        assertImportsUnchanged(publicRing.encoded)
    }

    @Test
    fun importPgpFile_acceptsAPreambleBeforeOneArmoredBlock() = runBlocking {
        assertImportsUnchanged("Key for Alice\n".toByteArray() + publicRingFile.readBytes())
    }

    @Test
    fun getPublicKeyPath_refusesARingCarryingAnAlgorithmThisBuildCannotRead() = runBlocking {
        // Written straight into the key directory, the way a synced ring arrives: sync unbundles
        // raw bytes and never goes through import, so the import guard cannot have seen this file.
        val keyId = repository.getKeys().single().publicKey.keyId
        publicRingFile.writeBytes(binaryRingWithUnknownSubkey())

        val outcome = repository.getPublicKeyPath(keyId)

        val cause = assertIs<PgpFailure.UnsupportedKeyAlgorithm>(assertIs<Outcome.Error>(outcome).cause)
        assertEquals(UNKNOWN_ALGORITHM_ID, cause.algorithmId)
    }

    @Test
    fun getKeys_stillListsARingWithAnUnreadableAlgorithmSoItCanBeDeleted() = runBlocking {
        val before = repository.getKeys().single().publicKey.keyId
        publicRingFile.writeBytes(binaryRingWithUnknownSubkey())

        // The user still needs to be able to select this key for deletion.
        assertEquals(before, repository.getKeys().single().publicKey.keyId)
    }

    /**
     * The test ring, in binary, with one extra public-subkey packet using a private algorithm
     * ID. BouncyCastle silently drops that subkey and reports the ring as whole.
     *
     * Binary rather than armored on purpose: bytes appended AFTER an armor block are invisible,
     * since the dearmorer stops at the tail line. A ring doctored that way would prove nothing.
     */
    private fun binaryRingWithUnknownSubkey(): ByteArray {
        val ring = PGPUtil.getDecoderStream(publicRingFile.inputStream()).use { it.readBytes() }
        return ring + unknownAlgorithmSubkeyPacket()
    }

    private fun unknownAlgorithmSubkeyPacket(secret: Boolean = false): ByteArray {
        val body = mutableListOf<Byte>()
        body += 4 // version
        repeat(4) { body += 0x00 } // creation time
        body += UNKNOWN_ALGORITHM_ID.toByte()
        repeat(32) { body += 0x2A } // stand-in key material
        val tag = if (secret) PacketTags.SECRET_SUBKEY else PacketTags.PUBLIC_SUBKEY
        val header = (0x80 or (tag shl 2)).toByte() // old format, one-byte length
        return byteArrayOf(header, body.size.toByte()) + body.toByteArray()
    }

    private suspend fun exportPublicRing(): File {
        val outcome = repository.exportPublicKey(publicRing.publicKey.keyID)
        return File(assertIs<Outcome.Success<String>>(outcome).value)
    }

    private fun assertOnlyPublicRing(bytes: ByteArray): PGPPublicKeyRing {
        val raw = bytes.toString(Charsets.ISO_8859_1)
        val decoded = ByteArrayOutputStream()
        val source = bytes.inputStream()
        // The decoder reports EOF at each armor footer. Read every block before checking tags.
        PGPUtil.getDecoderStream(source).use { decoder ->
            do {
                decoder.copyTo(decoded)
            } while (source.available() > 0)
        }
        val packets = decoded.toByteArray()
        val tags = BCPGInputStream(packets.inputStream()).use { input ->
            generateSequence { input.readPacket() }.map { it.packetTag }.toList()
        }
        assertTrue(Regex("-----BEGIN").findAll(raw).count() <= 1, "second armor block in export")
        assertFalse(PacketTags.SECRET_KEY in tags || PacketTags.SECRET_SUBKEY in tags, "secret packet in export")
        assertFalse(PacketTags.TRUST in tags, "trust packet in export")
        assertFalse(raw.contains("Comment:", ignoreCase = true), "armor comment in export")

        val factory = PGPObjectFactory(packets, BcKeyFingerprintCalculator())
        val objects = generateSequence { factory.nextObject() }.toList()
        assertEquals(1, objects.size)
        val ring = assertIs<PGPPublicKeyRing>(objects.single())
        assertTrue(ring.publicKey.fingerprint.contentEquals(publicRing.publicKey.fingerprint))
        return ring
    }

    @Test
    fun exportPublicKey_excludesASecondArmoredSecretRingAndWritesOutsidePgp() = runBlocking {
        publicRingFile.appendBytes(secretRingFile.readBytes())

        val exported = exportPublicRing()

        assertOnlyPublicRing(exported.readBytes())
        assertFalse(exported.canonicalFile.toPath().startsWith(File(localDir, "pgp").canonicalFile.toPath()))
    }

    @Test
    fun exportPublicKey_selectsOnlyTheRequestedRingFromOneArmoredBlock() = runBlocking<Unit> {
        val other = PgpKeys.createPgpKeyRingGenerator(
            userId = "Alice <alice@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "alice-password",
            s2kCount = 0x60,
        ).generatePublicKeyRing()
        publicRingFile.outputStream().use { out ->
            ArmoredOutputStream(out).use { armor ->
                other.encode(armor)
                publicRing.encode(armor)
            }
        }

        assertOnlyPublicRing(exportPublicRing().readBytes())
    }

    @Test
    fun exportPublicKey_exportsOneCopyOfARepeatedBinaryCertificate() = runBlocking<Unit> {
        check(secretRingFile.delete())
        val encoded = publicRing.encoded
        publicRingFile.writeBytes(encoded + encoded)

        val listed = repository.getKeys()
        assertEquals(1, listed.size)
        assertTrue(listed.single().publicKey.fingerprint == publicRingFile.ref(publicRing.publicKey).primaryFingerprint)

        assertOnlyPublicRing(exportPublicRing().readBytes())
    }

    @Test
    fun exportPublicKey_skipsAnOversizedFirstCopyOfTheSameCertificate() = runBlocking<Unit> {
        check(secretRingFile.delete())
        val oversized = File(pgpUserDir, "aaa_large_public.asc")
        oversized.outputStream().use { output ->
            output.write(publicRingFile.readBytes())
            val padding = ByteArray(8192) { '\n'.code.toByte() }
            repeat(1025) { output.write(padding) }
        }
        assertTrue(oversized.length() > 8L * 1024 * 1024)
        // The first copy must win the listing, or the test never exercises the export limit.
        val listed = repository.getKeys()
        assertEquals(1, listed.size)
        assertEquals(oversized.absolutePath, listed.single().publicKey.path)

        val exported = exportPublicRing()

        assertPublicExportPath(exported)
        assertOnlyPublicRing(exported.readBytes())
    }

    @Test
    fun exportPublicKey_dropsArmorCommentsAndTrustPackets() = runBlocking<Unit> {
        publicRingFile.outputStream().use { out ->
            ArmoredOutputStream.builder().setComment("local annotation").build(out).use { armor ->
                // A primary key's optional trust packet immediately follows the key packet.
                BCPGInputStream(publicRing.encoded.inputStream()).use { input ->
                    input.readPacket()
                    armor.write(publicRing.publicKey.publicKeyPacket.encoded)
                    armor.write(TrustPacket(1).encoded)
                    input.copyTo(armor)
                }
            }
        }

        assertOnlyPublicRing(exportPublicRing().readBytes())
    }

    @Test
    fun exportPublicKey_dropsTrustAfterPrimarySignaturesAndKeepsTheDirectKeySignature() = runBlocking<Unit> {
        val primary = publicRing.publicKey
        val id = primary.userIDs.next()
        val certification = primary.getSignaturesForID(id).asSequence().single { it.isCertification() }
        val signer = BcPGPContentSignerBuilder(primary.algorithm, HashAlgorithmTags.SHA512)
        val direct = PGPSignatureGenerator(signer, primary).apply {
            init(PGPSignature.DIRECT_KEY, PgpKeys.getPrivateKey(secretRing.secretKey, "test-password"))
        }.generateCertification(primary)

        // BC stores trust on the preceding signature. Direct-key and user-ID signatures
        // follow different encoding paths even though both are made by the primary.
        publicRingFile.writeBytes(
            primary.publicKeyPacket.encoded + direct.encoded + TrustPacket(1).encoded +
                UserIDPacket(id).encoded + certification.encoded + TrustPacket(2).encoded,
        )
        val source = publicRingFile.readBytes()
        val parsed = assertIs<PGPPublicKeyRing>(PGPObjectFactory(source, BcKeyFingerprintCalculator()).nextObject())
        assertTrue(parsed.publicKey.fingerprint.contentEquals(primary.fingerprint))
        assertTrue(parsed.publicKey.getSignaturesOfType(PGPSignature.DIRECT_KEY).hasNext())
        assertTrue(parsed.publicKey.getSignaturesForID(id).hasNext())
        val packets = BCPGInputStream(source.inputStream()).use { input ->
            generateSequence { input.readPacket() }.toList()
        }
        val trustedSignatures = packets.zipWithNext().mapNotNull { (packet, next) ->
            if (packet is SignaturePacket && next is TrustPacket) packet.signatureType else null
        }
        assertEquals(listOf(PGPSignature.DIRECT_KEY, certification.signatureType), trustedSignatures)

        val exported = exportPublicRing().readBytes()

        val key = assertOnlyPublicRing(exported).publicKey
        assertTrue(key.getSignaturesOfType(PGPSignature.DIRECT_KEY).asSequence().any {
            PGPSignature.isSignatureEncodingEqual(direct, it)
        })
    }

    private fun assertPublicExportPath(exported: File) {
        val path = exported.canonicalFile.toPath()
        assertTrue(path.startsWith(File(localDir, "crypt/public-keys").canonicalFile.toPath()))
        assertEquals(publicRingFile.name, path.fileName.toString())
        assertFalse(path.startsWith(File(localDir, "pgp").canonicalFile.toPath()))
    }

    @Test
    fun exportPublicKey_twoCertificatesInOneFileGetIndependentExports() = runBlocking<Unit> {
        val other = PgpKeys.createPgpKeyRingGenerator(
            userId = "Bob <bob@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "bob-password",
            s2kCount = 0x60,
        ).generatePublicKeyRing()
        publicRingFile.outputStream().use { out ->
            ArmoredOutputStream(out).use { armor ->
                publicRing.encode(armor)
                other.encode(armor)
            }
        }

        val first = exportPublicRing()
        val second = File(assertIs<Outcome.Success<String>>(repository.exportPublicKey(other.publicKey.keyID)).value)

        assertPublicExportPath(first)
        assertPublicExportPath(second)
        assertFalse(first.canonicalFile == second.canonicalFile, "second export reused the first path")
        assertOnlyPublicRing(first.readBytes())
        PGPUtil.getDecoderStream(second.inputStream()).use { input ->
            val factory = PGPObjectFactory(input, BcKeyFingerprintCalculator())
            val key = assertIs<PGPPublicKeyRing>(factory.nextObject()).publicKey
            assertTrue(key.fingerprint.contentEquals(other.publicKey.fingerprint))
            assertNull(factory.nextObject())
        }
    }

    @Test
    fun exportPublicKey_exportingTheSameCertificateTwiceGetsIndependentPaths() = runBlocking<Unit> {
        val first = exportPublicRing()
        val second = exportPublicRing()

        assertPublicExportPath(first)
        assertPublicExportPath(second)
        assertFalse(first.canonicalFile == second.canonicalFile, "repeated export reused the first path")
        assertOnlyPublicRing(first.readBytes())
        assertOnlyPublicRing(second.readBytes())
    }

    @Test
    fun exportPublicKey_replacingTheSourceDoesNotChangeTheExport() = runBlocking {
        val exported = exportPublicRing()
        val before = exported.readBytes()

        publicRingFile.writeBytes(secretRingFile.readBytes())

        assertTrue(exported.readBytes().contentEquals(before), "the shared bytes changed with the source")
    }

    @Test
    fun exportPublicKey_writesAFreshBinaryFileForABinaryRing() = runBlocking {
        publicRingFile.writeBytes(publicRing.encoded)

        val exported = exportPublicRing()
        val bytes = exported.readBytes()

        assertTrue(bytes.first().toInt() and 0x80 != 0, "expected binary packet header")
        assertOnlyPublicRing(bytes)
        assertPublicExportPath(exported)
    }

    @Test
    fun exportPublicKey_keepsAnArmoredRingArmored() = runBlocking<Unit> {
        val bytes = exportPublicRing().readBytes()

        assertTrue(bytes.decodeToString().startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----"))
        assertOnlyPublicRing(bytes)
    }

    @Test
    fun exportPublicKey_preservesUserIdsAndVerifiableSelfCertifications() = runBlocking {
        val key = assertOnlyPublicRing(exportPublicRing().readBytes()).publicKey

        val ids = key.userIDs.asSequence().toList()
        assertTrue(ids.isNotEmpty())
        assertTrue(ids == publicRing.publicKey.userIDs.asSequence().toList())
        for (id in ids) {
            assertTrue(key.getSignaturesForID(id).asSequence().any { signature ->
                if (!signature.isCertification()) return@any false
                signature.init(BcPGPContentVerifierBuilderProvider(), key)
                signature.verifyCertification(id, key)
            })
        }
    }

    @Test
    fun exportPublicKey_refusesAnUnsupportedAlgorithm() = runBlocking {
        publicRingFile.writeBytes(binaryRingWithUnknownSubkey())

        val outcome = repository.exportPublicKey(publicRing.publicKey.keyID)

        val cause = assertIs<PgpFailure.UnsupportedKeyAlgorithm>(assertIs<Outcome.Error>(outcome).cause)
        assertEquals(UNKNOWN_ALGORITHM_ID, cause.algorithmId)
    }

    @Test
    fun exportPublicKey_refusesASecretOnlyKey() = runBlocking {
        check(publicRingFile.delete())

        val outcome = repository.exportPublicKey(publicRing.publicKey.keyID)

        assertEquals(PgpFailure.SharePublicKeyFailure, assertIs<Outcome.Error>(outcome).cause)
    }

    @Test
    fun getPublicKeyPath_returnsThePublicRingFilePath() = runBlocking {
        val keyId = repository.getKeys().single().publicKey.keyId

        val outcome = repository.getPublicKeyPath(keyId)

        assertEquals(publicRingFile.absolutePath, assertIs<Outcome.Success<String>>(outcome).value)
    }

    @Test
    fun getPublicKeyPath_failsWhenOnlyTheSecretRingExists() = runBlocking<Unit> {
        val keyId = repository.getKeys().single().publicKey.keyId
        check(publicRingFile.delete())

        // The listing keeps the pair visible (decrypt flows rely on it) with the only path
        // there is — the secret ring's...
        assertEquals(secretRingFile.absolutePath, repository.getKeys().single().publicKey.path)
        // ...but the share flow gets an error, never that path.
        assertIs<Outcome.Error>(repository.getPublicKeyPath(keyId))
    }

    @Test
    fun getPublicKeyPath_skipsCombinedFilesThatAlsoCarryASecretRing() = runBlocking {
        // A single imported file can hold both rings concatenated (the GnuPG keyring layout);
        // sharing it would leak the secret ring. Sorts first, so it is the naive first match.
        writeCombinedRingFile("aaa_combined.pgp")

        val keyId = repository.getKeys().single().publicKey.keyId
        val outcome = repository.getPublicKeyPath(keyId)

        assertEquals(publicRingFile.absolutePath, assertIs<Outcome.Success<String>>(outcome).value)
    }

    @Test
    fun getPublicKeyPath_failsWhenEveryPublicRingFileAlsoCarriesASecretRing() = runBlocking<Unit> {
        writeCombinedRingFile("aaa_combined.pgp")
        check(publicRingFile.delete())

        val keyId = repository.getKeys().single().publicKey.keyId

        assertIs<Outcome.Error>(repository.getPublicKeyPath(keyId))
    }

    @Test
    fun getKeys_and_getPublicKeyPath_pickTheSameFileWhenDuplicatePublicRingsExist() = runBlocking {
        // Same public ring under a second name: the listing and the share flow must agree on
        // which file represents the key, or details would show one file and export another.
        PgpKeys.savePublicKeyRingToFile(publicRing, File(pgpUserDir, "zzz_dup_public_ring.asc").absolutePath)

        val pair = repository.getKeys().single()
        val outcome = repository.getPublicKeyPath(pair.publicKey.keyId)

        assertEquals(publicRingFile.absolutePath, pair.publicKey.path)
        assertEquals(publicRingFile.absolutePath, assertIs<Outcome.Success<String>>(outcome).value)
    }

    private val secretExports get() = File(localDir, "crypt/secret-keys")

    private fun assertSecretExport(exported: File, source: File, packets: ByteArray = secretRing.encoded) {
        assertTrue(exported.canonicalFile.toPath().startsWith(secretExports.canonicalFile.toPath()))
        assertFalse(source.canonicalFile == exported.canonicalFile)
        assertEquals("private-key-%016X.asc".format(secretRing.publicKey.keyID), exported.name)
        val raw = exported.readText()
        assertTrue(raw.startsWith("-----BEGIN PGP PRIVATE KEY BLOCK-----"))
        assertTrue(raw.trimEnd().endsWith("-----END PGP PRIVATE KEY BLOCK-----"))
        assertEquals(1, Regex("-----BEGIN").findAll(raw).count())
        val decoded = PGPUtil.getDecoderStream(exported.inputStream()).use { it.readBytes() }
        assertContentEquals(packets, decoded)
        val factory = PGPObjectFactory(decoded, BcKeyFingerprintCalculator())
        val ring = assertIs<PGPSecretKeyRing>(factory.nextObject())
        assertContentEquals(secretRing.publicKey.fingerprint, ring.publicKey.fingerprint)
        assertNull(factory.nextObject())
    }

    @Test
    fun getSecretKeyPath_omitsLooseBase64AndTextAndRestoresIntoAnEmptyAccount() = runBlocking {
        val other = otherKeyForDeletion().generateSecretKeyRing()
        val decryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider())
            .build("other-password".toCharArray())
        val plain = PGPSecretKeyRing.copyWithNewPassword(other, decryptor, null)
        val armor = secretRingFile.readText()
        val encrypted = encryptTo(publicRingFile.ref(publicRing.publicKey))
        val note = "Backup for someone else"
        for (ring in listOf(other, plain)) {
            val hidden = Base64.getEncoder().encodeToString(ring.encoded)
            for (text in listOf("$armor\n$hidden", "$armor\n$note\n$hidden", "$note\n$hidden\n$armor")) {
                secretRingFile.writeText(text)
                val exported = exportSecretRing()
                assertSecretExport(exported, secretRingFile)
                assertFalse(hidden in exported.readText())
                assertFalse(note in exported.readText())
                assertEquals(text, secretRingFile.readText())

                check(secretRingFile.delete())
                publicRingFile.delete()
                assertTrue(repository.getKeys().isEmpty())
                assertIs<Outcome.Success<Unit>>(repository.importPgpFile(exported.path))
                val restored = assertNotNull(repository.getKeys().single().secretKey)
                val opened = repository.decryptPgpMessage(
                    encrypted, PgpKeyRef(restored.path, restored.fingerprint), "test-password",
                )
                assertEquals("message", assertIs<Outcome.Success<PgpDecryption>>(opened).value.output)
                check(File(restored.path).delete())
            }
        }
    }

    @Test
    fun getSecretKeyPath_restoresEachSecretWithOnlyItsOwnPassphrase() = runBlocking {
        val decryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider())
            .build("test-password".toCharArray())
        val encryptor = PgpKeys.createSecretKeyEncryptor("subkey-password".toCharArray(), s2kCount = 0x60)
        val subkey = PGPSecretKey.copyWithNewPassword(originalSubkey(), decryptor, encryptor)
        val mixed = PGPSecretKeyRing.insertSecretKey(secretRing, subkey)
        secretRingFile.writeBytes(mixed.encoded)

        val exported = exportSecretRing()
        assertSecretExport(exported, secretRingFile, mixed.encoded)
        removeFixtureFiles()
        assertIs<Outcome.Success<Unit>>(repository.importPgpFile(exported.path))
        val restored = PgpKeys.loadSecretKeyRing(assertNotNull(repository.getKeys().single().secretKey).path)
        val primary = restored.secretKey
        val secondary = assertNotNull(restored.getSecretKey(subkey.fingerprint))
        assertEquals(secretRing.publicKey.keyID, PgpKeys.getPrivateKey(primary, "test-password").keyID)
        assertEquals(subkey.keyID, PgpKeys.getPrivateKey(secondary, "subkey-password").keyID)
        assertFailsWith<WrongPassphraseException> { PgpKeys.getPrivateKey(primary, "subkey-password") }
        assertFailsWith<WrongPassphraseException> { PgpKeys.getPrivateKey(secondary, "test-password") }
        Unit
    }

    @Test
    fun getSecretKeyPath_stripsTrustButKeepsAnUnknownSignatureAndOriginalPacketHeaders() = runBlocking {
        val signature = byteArrayOf(0x88.toByte(), 4, 99, 1, 2, 3)
        val source = secretRing.encoded + TrustPacket(2).encoded + signature
        secretRingFile.writeBytes(source)

        assertSecretExport(exportSecretRing(), secretRingFile, secretRing.encoded + signature)
        assertContentEquals(source, secretRingFile.readBytes())
    }

    @Test
    fun getSecretKeyPath_stripsAnExperimentalPacketInsideTheSecretRing() = runBlocking {
        secretRingFile.writeBytes(secretRing.encoded + byteArrayOf(0xfc.toByte(), 2, 1, 2))

        assertSecretExport(exportSecretRing(), secretRingFile)
    }

    @Test
    fun getSecretKeyPath_keepsTheNewerSubkeyAndDropsTheNonCriticalPacket() = runBlocking {
        val newer = newerSecretRing()
        val file = File(pgpUserDir, "zzz_newer.gpg")
        file.writeBytes(newer + byteArrayOf(0xfd.toByte(), 2, 1, 2))

        assertSecretExport(exportSecretRing(), file, newer)
    }

    @Test
    fun getSecretKeyPath_refusesAnOlderCopyWhenTheNewerRingHasAUserIdAfterItsSubkeys() = runBlocking {
        val file = File(pgpUserDir, "zzz_newer.gpg")
        file.writeBytes(newerSecretRing() + UserIDPacket("After the subkeys").encoded)
        val factory = PGPObjectFactory(file.readBytes(), BcKeyFingerprintCalculator())
        assertEquals(3, assertIs<PGPSecretKeyRing>(factory.nextObject()).size())

        assertIncompleteExport(file)
        assertTrue(secretExports.listFiles().isNullOrEmpty())
    }

    private fun newerSecretRing(): ByteArray {
        val older = secretRingFile.readBytes()
        saveWithMlKemSubkey("key", publicRing, secretRing)
        val newer = PgpKeys.loadSecretKeyRing(secretRingFile.path).encoded
        secretRingFile.writeBytes(older)
        return newer
    }

    @Test
    fun getSecretKeyPath_dropsMarkerAndPaddingPackets() = runBlocking {
        val marker = byteArrayOf(0xca.toByte(), 3) + "PGP".toByteArray()
        secretRingFile.writeBytes(secretRing.encoded + marker + PaddingPacket(ByteArray(8)).encoded)

        assertSecretExport(exportSecretRing(), secretRingFile)
    }

    private fun keyPacket(tag: Int, body: ByteArray): ByteArray {
        val bytes = ByteArrayOutputStream()
        BCPGOutputStream(bytes, tag, body.size.toLong()).use { it.write(body) }
        return bytes.toByteArray()
    }

    @Test
    fun getSecretKeyPath_refusesSurplusBytesInAPublicSubkey() = runBlocking {
        val body = originalSubkey().publicKey.publicKeyPacket.encodedContents
        val clean = primaryOnly().encoded + keyPacket(PacketTags.PUBLIC_SUBKEY, body)
        secretRingFile.writeBytes(clean)
        assertSecretExport(exportSecretRing(), secretRingFile, clean)

        secretRingFile.writeBytes(primaryOnly().encoded + keyPacket(PacketTags.PUBLIC_SUBKEY, body + byteArrayOf(1)))
        assertExportRefused("complete")
        assertTrue(secretExports.listFiles().isNullOrEmpty())
    }

    @Test
    fun getSecretKeyPath_refusesSurplusBytesAfterAnExternalSecretSubkeyLocator() = runBlocking {
        val subkey = BcPGPKeyPairGeneratorProvider().get(6, Date()).generateX25519KeyPair()
        // The v6 locator is one byte long. BC ignores the byte after it.
        val body = subkey.publicKey.publicKeyPacket.encodedContents +
            byteArrayOf(SecretKeyPacket.USAGE_EXTERNAL.toByte(), 1, 42, 99)
        secretRingFile.writeBytes(secretRing.encoded + keyPacket(PacketTags.SECRET_SUBKEY, body))
        assertEquals(3, PgpKeys.loadSecretKeyRing(secretRingFile.path).size())

        assertExportRefused("complete")
        assertTrue(secretExports.listFiles().isNullOrEmpty())
    }

    @Test
    fun getSecretKeyPath_ignoresUnsupportedSubkeysOfOtherSecretAndPublicRingsInTheSameBlock() = runBlocking {
        val contact = otherKeyForDeletion()
        val bytes = contact.generateSecretKeyRing().encoded + unknownAlgorithmSubkeyPacket(secret = true) +
            secretRing.encoded + contact.generatePublicKeyRing().encoded + unknownAlgorithmSubkeyPacket() +
            publicRing.encoded + unknownAlgorithmSubkeyPacket()
        secretRingFile.writeBytes(bytes)

        assertSecretExport(exportSecretRing(), secretRingFile)
        assertContentEquals(bytes, secretRingFile.readBytes())
    }

    @Test
    fun getSecretKeyPath_reportsAReadFailureOnANewerFile() = runBlocking {
        val newer = File(pgpUserDir, "zzz_newer.gpg").apply { writeBytes(newerSecretRing()) }
        try {
            if (!newer.setReadable(false, false) || newer.canRead()) return@runBlocking
            val result = privateExport()
            assertSecretExport(File(result.path), secretRingFile)
            assertEquals(listOf(newer.name), result.unreadableFiles)
            check(secretRingFile.delete())
            val error = assertIs<Outcome.Error>(repository.getSecretKeyPath(secretRing.publicKey.keyID, "test-password"))
            assertTrue(newer.name in error.message)
            assertFalse(pgpUserDir.path in error.message)
        } finally {
            newer.setReadable(true, true)
        }
    }

    @Test
    fun getSecretKeyPath_warnsAboutAnEmptySecretRingFileBesideAHealthyCopy() = runBlocking {
        val healthy = secretRingFile.copyTo(File(pgpUserDir, "backup.asc"))
        secretRingFile.writeText("")

        val result = privateExport()
        assertSecretExport(File(result.path), healthy)
        assertEquals(listOf(secretRingFile.name), result.unreadableFiles)
    }

    @Test
    fun getSecretKeyPath_skipsIntactUnsupportedPrimariesButWarnsAboutDamagedOnes() = runBlocking {
        val primary = BCPGInputStream.wrap(secretRing.encoded.inputStream()).readPacket() as SecretKeyPacket
        val version = primary.encodedContents.apply { this[0] = 99 }
        val algorithm = primary.encodedContents.apply { this[5] = UNKNOWN_ALGORITHM_ID.toByte() }
        val future = keyPacket(PacketTags.SECRET_KEY, version)
        val unknown = keyPacket(PacketTags.SECRET_KEY, algorithm)
        File(pgpUserDir, "future.gpg").writeBytes(future)
        val armor = ByteArrayOutputStream()
        ArmoredOutputStream(armor).use { it.write(unknown) }
        File(pgpUserDir, "unknown.asc").writeBytes(armor.toByteArray())
        File(pgpUserDir, "short.gpg").writeBytes(future.copyOf(future.size - 1))
        File(pgpUserDir, "truncated.gpg").writeBytes(unknown.copyOf(unknown.size - 1))
        File(pgpUserDir, "broken.gpg").writeBytes(keyPacket(PacketTags.SECRET_KEY, byteArrayOf(4, 0)))
        File(pgpUserDir, "mixed.asc").writeBytes(armor.toByteArray() +
            "\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n!!!!\n-----END PGP PRIVATE KEY BLOCK-----".toByteArray())

        val result = privateExport()
        assertSecretExport(File(result.path), secretRingFile)
        assertEquals(listOf("broken.gpg", "mixed.asc", "short.gpg", "truncated.gpg"), result.unreadableFiles)
    }

    @Test
    fun getSecretKeyPath_separatesWarningsFromTheRefusalWithOneFullStop() = runBlocking {
        File(pgpUserDir, "damaged.asc").writeText("-----BEGIN PGP PRIVATE KEY BLOCK-----\n")
        val keyId = secretRing.publicKey.keyID
        val locked = assertIs<Outcome.Error>(repository.getSecretKeyPath(keyId, "wrong"))
        assertEquals("the passphrase did not unlock this key. Could not fully check damaged.asc.", locked.message)

        secretRingFile.writeBytes(secretRing.encoded + unknownAlgorithmSubkeyPacket(secret = true))
        val unsupported = assertIs<Outcome.Error>(repository.getSecretKeyPath(keyId, "test-password"))
        assertEquals(
            "${secretRingFile.name} uses algorithm $UNKNOWN_ALGORITHM_ID, which this version cannot read. " +
                "Could not fully check damaged.asc.",
            unsupported.message,
        )
    }

    private val damagedPrivateArmor = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n!!!!\n-----END PGP PRIVATE KEY BLOCK-----"

    @Test
    fun getSecretKeyPath_reportsADamagedPrivateBlockAfterAnIdentifiablePublicKey() = runBlocking {
        val backup = File(pgpUserDir, "backup.asc")
        val certificate = publicRingFile.readText() + "\n"
        backup.writeText(certificate + damagedPrivateArmor)
        val result = privateExport()
        assertSecretExport(File(result.path), secretRingFile)
        assertEquals(listOf(backup.name), result.unreadableFiles)

        // Even the first tag may be damaged. This one decodes as a short public packet.
        backup.writeText(certificate + damagedPrivateArmor.replace("!!!!", "xgEE"))
        assertEquals(listOf(backup.name), privateExport().unreadableFiles)

        val primary = BCPGInputStream.wrap(secretRing.encoded.inputStream()).readPacket() as SecretKeyPacket
        val body = primary.encodedContents.apply { this[5] = UNKNOWN_ALGORITHM_ID.toByte() }
        val armor = ByteArrayOutputStream()
        ArmoredOutputStream(armor).use { it.write(keyPacket(PacketTags.SECRET_KEY, body)) }
        backup.writeBytes(certificate.toByteArray() + armor.toByteArray())
        assertTrue(privateExport().unreadableFiles.isEmpty())
        backup.writeBytes((certificate + "Backup: ").toByteArray() + armor.toByteArray())
        assertTrue(privateExport().unreadableFiles.isEmpty())
    }

    @Test
    fun getSecretKeyPath_namesUnidentifiedSecretFilesButNotJunkOrPublicArmor() = runBlocking {
        val damaged = damagedPrivateArmor
        File(pgpUserDir, "a.asc").writeText(damaged)
        File(pgpUserDir, "b.asc").writeText("Preamble\n   $damaged")
        File(pgpUserDir, "c.asc").writeText("Backup: $damaged")
        File(pgpUserDir, "d.gpg").writeBytes(byteArrayOf(0xc5.toByte(), 2, 4))
        File(pgpUserDir, "e.gpg").writeBytes(byteArrayOf(0x9c.toByte(), 2, 4))
        File(pgpUserDir, "junk.txt").writeText("not a key")
        File(pgpUserDir, "public.asc").writeText(damaged.replace("PRIVATE", "PUBLIC"))
        val names = listOf("a.asc", "b.asc", "c.asc", "d.gpg", "e.gpg")

        val result = privateExport()
        assertSecretExport(File(result.path), secretRingFile)
        assertEquals(names, result.unreadableFiles)
        val locked = assertIs<Outcome.Error>(repository.getSecretKeyPath(secretRing.publicKey.keyID, "wrong"))
        assertEquals(PgpFailure.WrongPassword, locked.cause)
        for (name in names) assertTrue(name in locked.message)
        check(secretRingFile.delete())
        val error = assertIs<Outcome.Error>(repository.getSecretKeyPath(secretRing.publicKey.keyID, "test-password"))
        for (name in names) assertTrue(name in error.message)
        assertFalse("junk.txt" in error.message)
        assertFalse("public.asc" in error.message)
    }

    @Test
    fun getSecretKeyPath_reportsOnlyUnreadableSecretCopiesOfThisKeyByFileName() = runBlocking {
        val damaged = secretRing.encoded.copyOf(secretRing.encoded.size - 1)
        File(pgpUserDir, "aaa_bad.gpg").writeBytes(damaged)
        File(pgpUserDir, "zzz_bad.gpg").writeBytes(damaged)
        val other = otherKeyForDeletion().generateSecretKeyRing().encoded
        File(pgpUserDir, "other.gpg").writeBytes(other.copyOf(other.size - 1))

        val result = privateExport()
        assertSecretExport(File(result.path), secretRingFile)
        assertEquals(listOf("aaa_bad.gpg", "zzz_bad.gpg"), result.unreadableFiles)
    }

    @Test
    fun getSecretKeyPath_reportsDamageInTheFileThatAlsoSuppliedTheExport() = runBlocking {
        val damaged = secretRing.encoded.copyOf(secretRing.encoded.size - 1)
        secretRingFile.writeBytes(secretRing.encoded + damaged)

        val result = privateExport()
        assertSecretExport(File(result.path), secretRingFile)
        assertEquals(listOf(secretRingFile.name), result.unreadableFiles)
    }

    @Test
    fun getSecretKeyPath_skipsATruncatedNewerRingAndNamesItWhenItIsAllThatRemains() = runBlocking {
        val older = secretRingFile.readBytes()
        saveWithMlKemSubkey("key", publicRing, secretRing)
        val newer = PgpKeys.loadSecretKeyRing(secretRingFile.path)
        val truncated = File(pgpUserDir, "zzz_truncated.gpg")
        truncated.writeBytes(newer.encoded.copyOf(newer.encoded.size - 1))
        secretRingFile.writeBytes(older)

        assertSecretExport(exportSecretRing(), secretRingFile)
        check(secretRingFile.delete())
        val error = assertIs<Outcome.Error>(repository.getSecretKeyPath(secretRing.publicKey.keyID, "test-password"))
        assertEquals(PgpFailure.ExportPrivateKeyFailure, error.cause)
        assertTrue(truncated.name in error.message)
        assertFalse(pgpUserDir.absolutePath in error.message)
    }

    @Test
    fun getSecretKeyPath_replacingTheSourceCannotChangeTheOwnerOnlyCopy() = runBlocking {
        val exported = exportSecretRing()
        secretRingFile.writeBytes(otherKeyForDeletion().generateSecretKeyRing().encoded)

        assertSecretExport(exported, secretRingFile)
        if (Files.getFileStore(exported.toPath()).supportsFileAttributeView("posix")) {
            for (dir in listOf(secretExports, exported.parentFile)) {
                assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(dir.toPath()))
            }
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(exported.toPath()))
        }
    }

    @Test
    fun getSecretKeyPath_neverFollowsLinksAtEitherOutputDirectory() = runBlocking {
        if (!Files.getFileStore(localDir.toPath()).supportsFileAttributeView("posix")) return@runBlocking
        for (dir in listOf(secretExports.parentFile, secretExports)) {
            dir.parentFile.mkdirs()
            Files.createSymbolicLink(dir.toPath(), pgpUserDir.toPath())
            try {
                val outcome = repository.getSecretKeyPath(secretRing.publicKey.keyID, "test-password")
                assertEquals(PgpFailure.ExportPrivateKeyFailure, assertIs<Outcome.Error>(outcome).cause)
                assertEquals(setOf(publicRingFile.name, secretRingFile.name), pgpUserDir.list()!!.toSet())
            } finally {
                Files.delete(dir.toPath())
            }
        }
    }

    @Test
    fun getSecretKeyPath_checksTheDurableWriteAndRemovesAnIncorrectCopy() = runBlocking {
        val writer = object : DurableWriter {
            override fun write(target: File, onTempCreated: (File) -> Unit, block: (java.io.OutputStream) -> Unit) {
                DurableFiles.write(target, onTempCreated, block)
                target.appendBytes("extra data".toByteArray())
            }
        }
        val faulty = LocalPgpRepository(
            platform = FakePlatform(localDir),
            coroutinesContextFacade = DefaultContextFacade(),
            pgpClient = PgpClient(),
            userPreferences = userPreferences,
            pgpTransferService = FakeTransferService(),
            pgpPreferences = pgpPreferences,
            durable = writer,
        )
        val result = faulty.getSecretKeyPath(secretRing.publicKey.keyID, "test-password")

        assertEquals(PgpFailure.ExportPrivateKeyFailure, assertIs<Outcome.Error>(result).cause)
        assertTrue(secretExports.listFiles().isNullOrEmpty())
    }

    @Test
    fun getSecretKeyPath_sweepsBeforeEveryAttemptAndDiscardOnlyRemovesItsOwnCopy() = runBlocking {
        val public = exportPublicRing()
        val first = exportSecretRing()
        val second = exportSecretRing()
        assertFalse(first.exists())
        val export = ExportPgpPrivateKey(repository)
        export.discard(first.path)
        export.discard(public.path)
        export.discard(secretRingFile.path)
        assertTrue(second.exists())
        export.discard(second.path)
        assertFalse(second.exists())
        val third = exportSecretRing()
        assertIs<Outcome.Error>(repository.getSecretKeyPath(secretRing.publicKey.keyID, "wrong"))
        assertFalse(third.exists())
        assertTrue(public.exists())
        assertTrue(secretRingFile.exists())
    }

    @Test
    fun getSecretKeyPath_aFailedSweepDoesNotHideTheNewExport() = runBlocking {
        val stale = File(secretExports, "export-stale")
        check(stale.mkdirs())
        val previous = File(stale, "previous.asc").apply { writeBytes(secretRingFile.readBytes()) }
        val posix = Files.getFileStore(stale.toPath()).supportsFileAttributeView("posix")
        if (posix) Files.setPosixFilePermissions(stale.toPath(), PosixFilePermissions.fromString("r-x------"))
        val removable = File(secretExports, "leftover.asc").apply { writeBytes(previous.readBytes()) }
        try {
            assertSecretExport(exportSecretRing(), secretRingFile)
            assertFalse(removable.exists())
        } finally {
            if (posix && stale.exists()) {
                Files.setPosixFilePermissions(stale.toPath(), PosixFilePermissions.fromString("rwx------"))
            }
        }
    }

    @Test
    fun clearingAndroidCryptOutputsRemovesAnOfferedCopyAndKeepsTheLiveRing() = runBlocking {
        val copy = exportSecretRing()
        val live = secretRingFile.readBytes()
        if (Files.getFileStore(localDir.toPath()).supportsFileAttributeView("posix")) {
            Files.createSymbolicLink(secretExports.toPath().resolve("linked"), pgpUserDir.toPath())
        }

        clearCryptOutputs(FakePlatform(localDir))

        assertFalse(copy.exists())
        assertContentEquals(live, secretRingFile.readBytes())
    }

    @Test
    fun changingThePassphraseAndDeletingAKeyClearAllPrivateExports() = runBlocking {
        val public = exportPublicRing()
        val first = exportSecretRing()
        val pair = repository.getKeys().single()
        assertIs<Outcome.Success<Unit>>(repository.changeKeyPassword(pair, "test-password", "new-password"))
        assertFalse(first.exists())

        val result = repository.getSecretKeyPath(secretRing.publicKey.keyID, "new-password")
        val second = File(assertIs<Outcome.Success<PgpPrivateKeyExport>>(result).value.path)
        assertTrue(second.exists())
        assertIs<Outcome.Success<Unit>>(repository.deletePgpKey(secretRing.publicKey.keyID))
        assertFalse(second.exists())
        assertTrue(public.exists())
    }

    @Test
    fun getSecretKeyPath_returnsACleanCopyForTheCorrectPassphrase() = runBlocking {
        assertSecretExport(exportSecretRing(), secretRingFile)
    }

    @Test
    fun getSecretKeyPath_refusesAWrongPassphrase() = runBlocking<Unit> {
        val keyId = repository.getKeys().single().publicKey.keyId

        val outcome = repository.getSecretKeyPath(keyId, "not-the-password")

        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(outcome).cause)
    }

    private fun commentedKeyPair() = runBlocking {
        secretRingFile.delete()
        publicRingFile.delete()
        val generator = PgpKeys.createPgpKeyRingGenerator(
            userId = COMMENTED_USER_ID,
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "test-password",
        )
        PgpKeys.saveSecretKeyRingToFile(generator.generateSecretKeyRing(), secretRingFile.absolutePath)
        PgpKeys.savePublicKeyRingToFile(generator.generatePublicKeyRing(), publicRingFile.absolutePath)
        repository.getKeys().single()
    }

    private fun ringUserIds(): List<String> =
        PgpKeys.getPublicKeyRing(publicRingFile.readBytes()).publicKey.userIDs.asSequence().toList()

    @Test
    fun modifyUserId_removesAUidCarryingAComment() = runBlocking<Unit> {
        val pair = commentedKeyPair()
        check(ringUserIds() == listOf(COMMENTED_USER_ID))

        val outcome = repository.modifyUserId(
            pair, "test-password", pair.publicKey.userIds.single(), UserIdAction.REMOVE
        )

        assertIs<Outcome.Success<Unit>>(outcome)
        assertTrue(ringUserIds().isEmpty())
    }

    @Test
    fun modifyUserId_revokingAUidWithACommentDoesNotAddASecondOne() = runBlocking<Unit> {
        val pair = commentedKeyPair()

        val outcome = repository.modifyUserId(
            pair, "test-password", pair.publicKey.userIds.single(), UserIdAction.REVOKE
        )

        assertIs<Outcome.Success<Unit>>(outcome)
        assertEquals(listOf(COMMENTED_USER_ID), ringUserIds())
    }

    @Test
    fun addSubKey_refusesRsa2048WithoutChangingEitherFile() = runBlocking<Unit> {
        val pair = repository.getKeys().single()
        val publicBefore = publicRingFile.readBytes()
        val secretBefore = secretRingFile.readBytes()

        val outcome = repository.addSubKey(pair, "test-password", PgpKeyAlgorithm.RSA_SIGN, 2048, 0)

        val error = assertIs<Outcome.Error>(outcome, "Adding an RSA-2048 signing subkey must fail")
        assertEquals("RSA keys must have at least 3072 bits", error.message, "Adding a subkey must explain the RSA minimum")
        assertContentEquals(publicBefore, publicRingFile.readBytes(), "Refusal must preserve the public ring")
        assertContentEquals(secretBefore, secretRingFile.readBytes(), "Refusal must preserve the secret ring")
    }

    // The four mutating paths test the passphrase at PgpKeys.getSecretKeyRing, before any write.
    @Test
    fun changeKeyPassword_refusesAWrongOldPassphrase() = runBlocking<Unit> {
        val pair = repository.getKeys().single()

        val outcome = repository.changeKeyPassword(pair, "not-the-password", "new-password")

        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(outcome).cause)
    }

    @Test
    fun addSubKey_refusesAWrongPassphrase() = runBlocking<Unit> {
        val pair = repository.getKeys().single()

        val outcome = repository.addSubKey(pair, "not-the-password", PgpKeyAlgorithm.RSA_SIGN, 3072, 0)

        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(outcome).cause)
    }

    @Test
    fun modifyUserId_refusesAWrongPassphrase() = runBlocking<Unit> {
        val pair = repository.getKeys().single()
        val userId = pair.publicKey.userIds.single()

        val outcome = repository.modifyUserId(pair, "not-the-password", userId, UserIdAction.REVOKE)

        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(outcome).cause)
    }

    @Test
    fun modifySubKey_refusesAWrongPassphrase() = runBlocking<Unit> {
        val pair = repository.getKeys().single()
        val subKeyId = pair.publicKey.subKeys.first().keyId.toString()

        val outcome = repository.modifySubKey(pair, "not-the-password", subKeyId, SubKeyAction.REVOKE)

        assertEquals(PgpFailure.WrongPassword, assertIs<Outcome.Error>(outcome).cause)
    }

    @Test
    fun getSecretKeyPath_selectsTheFirstCompleteRingEvenInAMultiKeyFile() = runBlocking {
        val shared = File(pgpUserDir, "aaa_multi_secret.pgp")
        writeMultiKeySecretFile(shared.name)
        // Distinguish the later copy by its packets now that both export under the same name.
        secretRingFile.writeBytes(secretRing.encoded + byteArrayOf(0x88.toByte(), 4, 99, 1, 2, 3))

        assertSecretExport(exportSecretRing(), shared)
    }

    @Test
    fun getSecretKeyPath_extractsTheOnlyCopyFromAMultiKeySecretFile() = runBlocking {
        val shared = File(pgpUserDir, "aaa_multi_secret.pgp")
        writeMultiKeySecretFile(shared.name)
        val before = shared.readBytes()
        check(secretRingFile.delete())

        assertSecretExport(exportSecretRing(), shared)
        assertContentEquals(before, shared.readBytes())
    }

    @Test
    fun getSecretKeyPath_acceptsACombinedPublicAndSecretFileOfTheSameKey() = runBlocking {
        writeCombinedRingFile("aaa_combined.pgp")
        check(secretRingFile.delete())

        assertSecretExport(exportSecretRing(), File(pgpUserDir, "aaa_combined.pgp"))
    }

    @Test
    fun getSecretKeyPath_refusesAnUnprotectedSubkeyUnderAProtectedPrimary() = runBlocking {
        val decryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider())
            .build("test-password".toCharArray())
        val unprotected = PGPSecretKey.copyWithNewPassword(originalSubkey(), decryptor, null)
        val mixed = PGPSecretKeyRing.insertSecretKey(secretRing, unprotected)
        PgpKeys.saveSecretKeyRingToFile(mixed, secretRingFile.absolutePath)
        val stored = PgpKeys.getSecretKeyRing(secretRingFile.readBytes(), "test-password")
        assertTrue(stored.secretKey.s2KUsage != SecretKeyPacket.USAGE_NONE)
        assertEquals(SecretKeyPacket.USAGE_NONE, stored.secretKeys.asSequence().single { !it.isMasterKey }.s2KUsage)

        val outcome = repository.getSecretKeyPath(secretRing.publicKey.keyID, "test-password")

        val error = assertIs<Outcome.Error>(outcome)
        assertEquals(PgpFailure.ExportPrivateKeyFailure, error.cause)
        assertTrue(secretRingFile.name in error.message)
    }

    @Test
    fun getSecretKeyPath_skipsAnEarlierCompleteCopyWithAnUnprotectedSubkey() = runBlocking {
        val decryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider())
            .build("test-password".toCharArray())
        val unprotected = PGPSecretKey.copyWithNewPassword(originalSubkey(), decryptor, null)
        val earlier = File(pgpUserDir, "aaa_unprotected.gpg")
        earlier.writeBytes(PGPSecretKeyRing.insertSecretKey(secretRing, unprotected).encoded)

        val result = privateExport()
        assertSecretExport(File(result.path), secretRingFile)
        assertTrue(result.unreadableFiles.isEmpty())
    }

    @Test
    fun getSecretKeyPath_skipsAnEarlierCopyMissingTheSubkey() = runBlocking {
        File(pgpUserDir, "aaa_old.gpg").writeBytes(primaryOnly().encoded)

        assertSecretExport(exportSecretRing(), secretRingFile)
    }

    @Test
    fun getSecretKeyPath_keepsTheFirstCompleteCopyAheadOfALaterIncompleteOne() = runBlocking {
        secretRingFile.copyTo(File(pgpUserDir, "second_complete.asc"))
        File(pgpUserDir, "zzz_old.gpg").writeBytes(primaryOnly().encoded)

        assertSecretExport(exportSecretRing(), secretRingFile)
    }

    @Test
    fun getSecretKeyPath_countsOnlyNonEmptySubkeys() = runBlocking {
        val public = originalSubkey().publicKey
        val stub = PGPSecretKey(
            SecretSubkeyPacket(
                public.publicKeyPacket, SymmetricKeyAlgorithmTags.NULL, SecretKeyPacket.USAGE_SHA1,
                S2K.gnuDummyS2K(S2K.GNUDummyParams.noPrivateKey()), null, null,
            ),
            public,
        )
        val stubFile = File(pgpUserDir, "aaa_stub.gpg")
        stubFile.writeBytes(PGPSecretKeyRing.insertSecretKey(secretRing, stub).encoded)
        val reloaded = PgpKeys.loadSecretKeyRing(stubFile.path)
        assertTrue(reloaded.secretKeys.asSequence().single { !it.isMasterKey }.isPrivateKeyEmpty)

        assertSecretExport(exportSecretRing(), secretRingFile)
        stubFile.writeBytes(primaryOnly().encoded)
        secretRingFile.writeBytes(reloaded.encoded)
        assertSecretExport(exportSecretRing(), stubFile, primaryOnly().encoded)
    }

    @Test
    fun getSecretKeyPath_namesBothFilesWhenEachLacksADifferentSubkey() = runBlocking {
        addRsaEncryptionSubkey()
        val expanded = PgpKeys.loadSecretKeyRing(secretRingFile.path)
        val other = File(pgpUserDir, "other.gpg")
        other.writeBytes(PGPSecretKeyRing.removeSecretKey(expanded, originalSubkey()).encoded)
        PgpKeys.saveSecretKeyRingToFile(secretRing, secretRingFile.absolutePath)

        assertIncompleteExport(other)
    }

    @Test
    fun getSecretKeyPath_selectsTheOnlyCompleteCopyInASharedFile() = runBlocking {
        val shared = File(pgpUserDir, "shared.gpg")
        writeMultiKeySecretFile(shared.name)
        secretRingFile.writeBytes(primaryOnly().encoded)

        assertSecretExport(exportSecretRing(), shared)
    }

    @Test
    fun getSecretKeyPath_countsACompleteCopyInASecondArmoredBlock() = runBlocking {
        val shared = File(pgpUserDir, "shared.asc")
        PgpKeys.savePublicKeyRingToFile(otherKeyForDeletion().generatePublicKeyRing(), shared.path)
        shared.appendBytes(secretRingFile.readBytes())
        secretRingFile.writeBytes(primaryOnly().encoded)

        assertSecretExport(exportSecretRing(), shared)
    }

    @Test
    fun getSecretKeyPath_acceptsTheSamePublicKeyAfterTheSecretBlock() = runBlocking {
        secretRingFile.appendBytes(publicRingFile.readBytes())

        assertExportWithTrailingContent()
    }

    @Test
    fun getSecretKeyPath_acceptsTextAfterTheSecretBlockAndSkipsAnUnparseableFile() = runBlocking {
        File(pgpUserDir, "aaa_broken.asc").writeText("not a key")
        secretRingFile.appendBytes("\nBackup for Alice\n".toByteArray())

        assertExportWithTrailingContent()
    }

    private suspend fun assertExportWithTrailingContent() {
        val exported = exportSecretRing()
        assertSecretExport(exported, secretRingFile)
        val backup = exported.copyTo(File(localDir, "backup.asc"))
        assertIs<Outcome.Success<Unit>>(repository.importPgpFile(backup.path))
    }

    @Test
    fun getSecretKeyPath_omitsAnotherKeyInASecondArmoredBlock() = runBlocking {
        PgpKeys.savePublicKeyRingToFile(otherKeyForDeletion().generatePublicKeyRing(), senderFile.path)
        secretRingFile.appendBytes(senderFile.readBytes())

        assertSecretExport(exportSecretRing(), secretRingFile)
    }

    @Test
    fun getSecretKeyPath_omitsASecondSecretRingEvenForTheSameKey() = runBlocking {
        secretRingFile.appendBytes(secretRingFile.readBytes())

        assertSecretExport(exportSecretRing(), secretRingFile)
    }

    @Test
    fun getSecretKeyPath_omitsAnUnreadableBlockAfterTheSecretRing() = runBlocking {
        val broken = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\ninvalid!\n-----END PGP PUBLIC KEY BLOCK-----\n"
        secretRingFile.appendBytes(broken.toByteArray())

        assertSecretExport(exportSecretRing(), secretRingFile)
    }

    @Test
    fun getSecretKeyPath_doesNotTreatBinaryPacketsAfterArmorAsText() = runBlocking {
        secretRingFile.appendBytes(otherKeyForDeletion().generateSecretKeyRing().encoded)

        assertSecretExport(exportSecretRing(), secretRingFile)
    }

    @Test
    fun getSecretKeyPath_isNotBlockedByAPublicFileItCannotRead() = runBlocking {
        val public = File(pgpUserDir, "aaa_public.gpg")
        public.writeBytes(publicRing.encoded + unknownAlgorithmSubkeyPacket())
        assertSecretExport(exportSecretRing(), secretRingFile)

        public.writeBytes(publicRing.encoded + byteArrayOf(0x01, 0x02, 0x03))
        assertSecretExport(exportSecretRing(), secretRingFile)
    }

    @Test
    fun getSecretKeyPath_exportsTheHealthyCopyBesideADamagedOne() = runBlocking {
        val damaged = File(pgpUserDir, "aaa_damaged.gpg")
        damaged.writeBytes(secretRing.encoded + byteArrayOf(0x01, 0x02, 0x03))

        assertSecretExport(exportSecretRing(), secretRingFile)
    }

    @Test
    fun getSecretKeyPath_refusesAnOlderCopyWhenADamagedOneHoldsAnotherSubkey() = runBlocking {
        val older = secretRingFile.readBytes()
        saveWithMlKemSubkey("key", publicRing, secretRing)
        val damaged = File(pgpUserDir, "zzz_damaged.gpg")
        damaged.writeBytes(PgpKeys.loadSecretKeyRing(secretRingFile.path).encoded + byteArrayOf(0x01, 0x02, 0x03))
        secretRingFile.writeBytes(older)

        assertIncompleteExport(damaged)
    }

    private suspend fun assertExportRefused(reason: String) {
        val error = assertIs<Outcome.Error>(repository.getSecretKeyPath(secretRing.publicKey.keyID, "test-password"))
        assertEquals(PgpFailure.ExportPrivateKeyFailure, error.cause)
        assertTrue(reason in error.message)
        assertTrue(secretRingFile.name in error.message)
        assertFalse(pgpUserDir.absolutePath in error.message)
    }

    @Test
    fun getSecretKeyPath_refusesAnOlderCopyWhenAnotherHasAnUnsupportedSecretSubkey() = runBlocking {
        val newer = File(pgpUserDir, "zzz_newer.gpg")
        newer.writeBytes(secretRing.encoded + unknownAlgorithmSubkeyPacket(secret = true))

        assertUnsupportedExport(newer)
    }

    @Test
    fun getSecretKeyPath_checksAnUnsupportedSecretSubkeyInALaterArmoredBlock() = runBlocking {
        val newer = File(pgpUserDir, "zzz_newer.asc")
        PgpKeys.savePublicKeyRingToFile(otherKeyForDeletion().generatePublicKeyRing(), newer.path)
        val block = ByteArrayOutputStream()
        ArmoredOutputStream(block).use {
            secretRing.encode(it)
            it.write(unknownAlgorithmSubkeyPacket(secret = true))
        }
        newer.appendBytes(block.toByteArray())

        assertUnsupportedExport(newer)
    }

    private suspend fun assertUnsupportedExport(file: File) {
        val error = assertIs<Outcome.Error>(repository.getSecretKeyPath(secretRing.publicKey.keyID, "test-password"))
        assertEquals(UNKNOWN_ALGORITHM_ID, assertIs<PgpFailure.UnsupportedKeyAlgorithm>(error.cause).algorithmId)
        assertTrue(file.name in error.message)
        assertFalse(pgpUserDir.absolutePath in error.message)
    }

    @Test
    fun getSecretKeyPath_restoresAnAddedRsaSubkeyThatDecryptsItsMessage() = runBlocking {
        addRsaEncryptionSubkey()
        val old = File(pgpUserDir, "aaa_old.gpg")
        old.writeBytes(secretRing.encoded)
        val added = PgpKeys.loadPublicKeyRing(publicRingFile.path).publicKeys.asSequence()
            .single { it.algorithm == PublicKeyAlgorithmTags.RSA_GENERAL }
        val plain = File(localDir, "plain.txt").apply { writeText("for the added subkey") }
        val encrypted = ByteArrayOutputStream()
        PgpHelper.encryptFile(encrypted, plain, added, armor = true, withIntegrityCheck = true)

        val backup = exportSecretRing().copyTo(File(localDir, "backup.asc"))
        check(old.delete())
        removeFixtureFiles()
        assertIs<Outcome.Success<Unit>>(repository.importPgpFile(backup.absolutePath))
        val restored = assertNotNull(repository.getKeys().single().secretKey)
        val decrypted = repository.decryptPgpMessage(
            encrypted.toByteArray().decodeToString(), PgpKeyRef(restored.path, restored.fingerprint), "test-password",
        )
        assertEquals("for the added subkey", assertIs<Outcome.Success<PgpDecryption>>(decrypted).value.output)
    }

    private fun originalSubkey() = secretRing.secretKeys.asSequence().single { !it.isMasterKey }

    private fun primaryOnly() = PGPSecretKeyRing.removeSecretKey(secretRing, originalSubkey())

    private suspend fun addRsaEncryptionSubkey() {
        val pair = repository.getKeys().single()
        val outcome = repository.addSubKey(pair, "test-password", PgpKeyAlgorithm.RSA_ENCRYPT, 3072, 0)
        assertIs<Outcome.Success<Unit>>(outcome)
    }

    private suspend fun exportSecretRing(): File = File(privateExport().path)

    private suspend fun privateExport(): PgpPrivateKeyExport {
        val outcome = repository.getSecretKeyPath(secretRing.publicKey.keyID, "test-password")
        return assertIs<Outcome.Success<PgpPrivateKeyExport>>(outcome).value
    }

    private suspend fun assertIncompleteExport(other: File) {
        val error = assertIs<Outcome.Error>(repository.getSecretKeyPath(secretRing.publicKey.keyID, "test-password"))
        assertEquals(PgpFailure.ExportPrivateKeyFailure, error.cause)
        assertTrue(secretRingFile.name in error.message)
        assertTrue(other.name in error.message)
        assertFalse(pgpUserDir.absolutePath in error.message)
        assertFalse(publicRingFile.name in error.message)
    }

    @Test
    fun getSecretKeyPath_refusesAnUnencryptedSecretRingUnderAnyPassphrase() = runBlocking<Unit> {
        // A ring whose keys carry no passphrase protection "unlocks" under ANY input — BC's
        // extract just passes the plaintext through. Accepting that would both fake the
        // verification and ship an unprotected secret ring.
        val decryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider())
            .build("test-password".toCharArray())
        val unencrypted = PGPSecretKeyRing.copyWithNewPassword(secretRing, decryptor, null)
        check(secretRingFile.delete())
        PgpKeys.saveSecretKeyRingToFile(unencrypted, secretRingFile.absolutePath)
        val keyId = repository.getKeys().single().publicKey.keyId

        assertEquals(
            PgpFailure.ExportPrivateKeyFailure,
            assertIs<Outcome.Error>(repository.getSecretKeyPath(keyId, "test-password")).cause,
        )
        assertEquals(
            PgpFailure.ExportPrivateKeyFailure,
            assertIs<Outcome.Error>(repository.getSecretKeyPath(keyId, "anything at all")).cause,
        )
    }

    @Test
    fun getSecretKeyPath_refusesAGnuDummySecretKeyStub() = runBlocking<Unit> {
        // gpg --export-secret-subkeys writes the primary as a GNU-dummy stub; BC extracts it to
        // null WITHOUT throwing, so "no exception" must never count as a verified unlock.
        writeGnuDummySecretRing("aaa_dummy_secret.gpg")
        val keyId = repository.getKeys().single().publicKey.keyId
        check(secretRingFile.delete())

        val outcome = repository.getSecretKeyPath(keyId, "test-password")

        assertEquals(PgpFailure.ExportPrivateKeyFailure, assertIs<Outcome.Error>(outcome).cause)
    }

    @Test
    fun getSecretKeyPath_unlocksABinaryUnarmoredSecretRing() = runBlocking {
        // Imports copy files verbatim, so a secret ring can sit on disk in binary form.
        val keyId = repository.getKeys().single().publicKey.keyId
        check(secretRingFile.delete())
        val binaryFile = File(pgpUserDir, "key_secret_ring.gpg")
        binaryFile.outputStream().use { secretRing.encode(it) }

        val outcome = repository.getSecretKeyPath(keyId, "test-password")

        assertSecretExport(File(assertIs<Outcome.Success<PgpPrivateKeyExport>>(outcome).value.path), binaryFile)
    }

    @Test
    fun keyListingIgnoresTempStagingFiles() = runBlocking {
        // VALID ring bytes under a temp-staging name that sorts FIRST: without the filter the
        // first-in-name-order dedup would list the staging file's path — a path about to vanish
        // on the atomic replace, or permanent debris after a crashed writer.
        val temp = File(pgpUserDir, "aaa_staged.3${DirectoryBundler.TEMP_FILE_SUFFIX}")
        PgpKeys.savePublicKeyRingToFile(publicRing, temp.absolutePath)

        val pair = repository.getKeys().single()

        assertEquals(publicRingFile.absolutePath, pair.publicKey.path)
        assertEquals(
            publicRingFile.absolutePath,
            assertIs<Outcome.Success<String>>(repository.getPublicKeyPath(pair.publicKey.keyId)).value,
        )
    }

    @Test
    fun getSecretKeyPath_neverResolvesToATempStagingFile() = runBlocking<Unit> {
        val keyId = repository.getKeys().single().publicKey.keyId
        val temp = File(pgpUserDir, "aaa_staged.7${DirectoryBundler.TEMP_FILE_SUFFIX}")
        PgpKeys.saveSecretKeyRingToFile(secretRing, temp.absolutePath)
        check(secretRingFile.delete())

        // The only file holding the secret ring is staging debris; exporting it would hand out
        // a path with no durability contract.
        assertIs<Outcome.Error>(repository.getSecretKeyPath(keyId, "test-password"))
    }

    /**
     * Every mutating PGP operation takes `pgp/<user>/`'s artifact-directory lock.
     *
     * The lock is taken in this class rather than in `PgpClient`, because `PgpClient` is handed file
     * paths and would have to guess the artifact directory from a ring's own parent — the mistake
     * `DirectoryBundler` documents for the conflict store. The cost of that choice is that the wrap
     * is per-call-site and can be dropped by a future edit without breaking any behavioural test,
     * since the race it reopens needs a concurrent sync to show. Hence these.
     *
     * Asserted by holding the lock and watching the call fail to finish. Every operation here is
     * milliseconds against a temp directory, so a second without completing means it is waiting, and
     * the only thing it can be waiting for is the lock this thread holds.
     */
    /**
     * Import preserves a ring it would have replaced, instead of destroying it.
     *
     * Import keeps the SOURCE's filename, so a file named after one already in the key directory
     * landed on it and `Files.copy(REPLACE_EXISTING)` overwrote it outright. Sync stopped being able
     * to lose key material; this was the same loss through a different door — no conflict, no peer,
     * no exotic input, just a picker and a matching name.
     *
     * The displaced file goes where a sync-displaced one goes and is restorable from the same screen,
     * which is why that screen is titled for the displacement rather than for sync.
     */
    @Test
    fun importPgpFile_preservesTheRingItWouldHaveReplaced() = runBlocking {
        val displaced = ByteArray(64) { 0x5E }
        val live = File(pgpUserDir, "friend_public.asc").apply { writeBytes(displaced) }
        val incoming = File(localDir, "friend_public.asc").apply { writeBytes(publicRingFile.readBytes()) }

        assertIs<Outcome.Success<Unit>>(repository.importPgpFile(incoming.absolutePath))

        assertContentEquals(
            publicRingFile.readBytes(),
            live.readBytes(),
            "the imported ring is live afterwards",
        )
        val preserved = DirectoryBundler.preservedCopies(pgpUserDir)
        assertEquals(1, preserved.size, "exactly one version was displaced")
        assertContentEquals(
            displaced,
            preserved.single().readBytes(),
            "and the ring it replaced was kept, not destroyed",
        )
    }

    /**
     * Importing a file that IS the destination leaves it alone.
     *
     * A file picker points at the key directory as readily as anywhere else, so "import the ring you
     * already have" is a thing a user does. `Files.copy(f, f, REPLACE_EXISTING)` had always been a
     * harmless no-op — until the preserve was added ahead of it, which renamed the file into the
     * conflict store and left the copy reading a path that no longer existed. The ring vanished from
     * the live directory and the user was told only that the import failed.
     *
     * Staging the source before displacing anything is what makes it safe, and it is why this asserts
     * the ring is still live rather than merely that the call succeeded.
     */
    @Test
    fun importPgpFile_importingTheLiveRingItselfIsANoOp() = runBlocking {
        val live = File(pgpUserDir, "self_public.asc").apply { writeBytes(publicRingFile.readBytes()) }

        repository.importPgpFile(live.absolutePath)

        assertTrue(live.isFile, "the ring the user pointed at must still be there")
        assertContentEquals(publicRingFile.readBytes(), live.readBytes(), "and unchanged")
    }

    /** The ordinary case still writes straight through, with nothing to preserve. */
    @Test
    fun importPgpFile_preservesNothingWhenTheNameIsFree() = runBlocking {
        val incoming = File(localDir, "brand_new.asc").apply { writeBytes(publicRingFile.readBytes()) }

        assertIs<Outcome.Success<Unit>>(repository.importPgpFile(incoming.absolutePath))

        assertTrue(File(pgpUserDir, "brand_new.asc").isFile)
        assertTrue(
            DirectoryBundler.preservedCopies(pgpUserDir).isEmpty(),
            "importing to a free name displaces nothing",
        )
    }

    @Test
    fun importPgpFile_takesTheArtifactLock() {
        val exported = File(localDir, "friend_public.asc").apply { writeBytes(publicRingFile.readBytes()) }
        assertHoldsArtifactLockWhileRunning("importPgpFile") { repository.importPgpFile(exported.absolutePath) }
    }

    @Test
    fun deletePgpKey_takesTheArtifactLock() {
        val keyId = runBlocking { repository.getKeys().single().publicKey.keyId }
        assertHoldsArtifactLockWhileRunning("deletePgpKey") { repository.deletePgpKey(keyId) }
    }

    @Test
    fun createPublicKeyFile_takesTheArtifactLock() {
        check(publicRingFile.delete())
        assertHoldsArtifactLockWhileRunning("createPublicKeyFile") {
            repository.createPublicKeyFile(secretRing.publicKey.keyID)
        }
    }

    @Test
    fun createPgpKey_takesTheArtifactLock() {
        assertHoldsArtifactLockWhileRunning("createPgpKey") {
            repository.createPgpKey(
                name = "fresh",
                email = "fresh@example.com",
                password = "test-password",
                algorithm = ai.passman.domain.pgp.model.PgpKeyAlgorithm.ED25519,
                length = 256,
                expiration = 0,
            )
        }
    }

    @Test
    fun changeKeyPassword_takesTheArtifactLock() {
        val pair = runBlocking { repository.getKeys().single() }
        assertHoldsArtifactLockWhileRunning("changeKeyPassword") {
            repository.changeKeyPassword(pair, "test-password", "another-password")
        }
    }

    @Test
    fun modifySubKey_takesTheArtifactLock() {
        val pair = runBlocking { repository.getKeys().single() }
        val subKeyId = requireNotNull(pair.secretKey).keyId.toString()
        assertHoldsArtifactLockWhileRunning("modifySubKey") {
            repository.modifySubKey(pair, "test-password", subKeyId, ai.passman.domain.pgp.model.SubKeyAction.REVOKE)
        }
    }

    @Test
    fun modifyUserId_takesTheArtifactLock() {
        val pair = runBlocking { repository.getKeys().single() }
        assertHoldsArtifactLockWhileRunning("modifyUserId") {
            repository.modifyUserId(
                pair,
                "test-password",
                ai.passman.domain.pgp.model.UserId(name = "Other", email = "other@example.com", isRevoked = false),
                ai.passman.domain.pgp.model.UserIdAction.ADD,
            )
        }
    }

    @Test
    fun addSubKey_takesTheArtifactLock() {
        val pair = runBlocking { repository.getKeys().single() }
        assertHoldsArtifactLockWhileRunning("addSubKey") {
            repository.addSubKey(
                pair,
                "test-password",
                ai.passman.domain.pgp.model.PgpKeyAlgorithm.RSA_SIGN,
                3072,
                0,
            )
        }
    }

    @Test
    fun importBundledDeveloperKey_takesTheArtifactLock() {
        assertHoldsArtifactLockWhileRunning("importBundledDeveloperKey") {
            repository.importBundledDeveloperKey(force = true)
        }
    }

    /**
     * Assert [call] actually **holds** the artifact-directory lock while it runs.
     *
     * Not "assert it fails to finish within a second". That was the first version of this helper and
     * it was worthless for exactly the calls that matter: a key-password change or an RSA keygen
     * takes longer than a second on its own, so the assertion passed whether or not the lock was
     * ever taken. Mutation caught it — deleting the wrap from `changeKeyPassword` left the test
     * green.
     *
     * This observes the lock itself instead, which is independent of how long the call takes. While
     * the worker runs, the probe repeatedly asks the OS for the same file lock. Within one JVM a
     * request that collides with an existing lock raises [OverlappingFileLockException] rather than
     * waiting, so one such observation is proof the call was holding it at that instant. A call that
     * never takes the lock produces no observation however long it runs.
     */
    private fun assertHoldsArtifactLockWhileRunning(name: String, call: suspend () -> Unit) {
        val lockFile = File(pgpUserDir.parentFile, "${pgpUserDir.name}.lock")
        var observed = false
        // Retried, because a miss is not a failure - see the same helper in
        // JvmKeyStoreClientArtifactLockTest. A call holding the lock only for microseconds can finish
        // between two samples; missing N times in a row is what stops being plausible, and a call
        // that never takes the lock produces no observation however many times it runs.
        repeat(PROBE_ATTEMPTS) {
            if (observed) return@repeat
            val running = java.util.concurrent.atomic.AtomicBoolean(true)
            val worker = kotlin.concurrent.thread {
                try {
                    runCatching { runBlocking { call() } }
                } finally {
                    running.set(false)
                }
            }
            while (running.get() && !observed) {
                observed = artifactLockIsHeld(lockFile)
                Thread.onSpinWait()
            }
            worker.join(java.util.concurrent.TimeUnit.SECONDS.toMillis(120))
        }

        assertTrue(
            observed,
            "$name must hold the artifact-directory lock while it writes; the probe never collided " +
                "with it across $PROBE_ATTEMPTS attempts",
        )
    }

    /** True when some code in this JVM currently holds the OS lock on [lockFile]. */
    private fun artifactLockIsHeld(lockFile: File): Boolean {
        if (!lockFile.isFile) return false
        return try {
            java.nio.channels.FileChannel.open(
                lockFile.toPath(),
                java.nio.file.StandardOpenOption.WRITE,
            ).use { channel ->
                val lock = channel.tryLock()
                if (lock == null) {
                    true // held by another process; cannot happen in a test, but it is still "held"
                } else {
                    lock.release()
                    false
                }
            }
        } catch (_: java.nio.channels.OverlappingFileLockException) {
            true // held elsewhere in this JVM - the worker
        } catch (_: java.io.IOException) {
            false
        }
    }

    @Test
    fun encryptPgpFile_writesWhereThePlatformSaysNotBesideTheSource() = runBlocking {
        val sourceDir = File(localDir, "elsewhere").apply { mkdirs() }
        val source = File(sourceDir, "notes.txt").apply { writeText("secret") }

        val outcome = repository.encryptPgpFile(source.absolutePath, publicRingFile.ref(publicRing.publicKey))

        val produced = File(assertIs<Outcome.Success<String>>(outcome).value)
        assertEquals(File(localDir, "crypt").canonicalFile, produced.canonicalFile.parentFile)
        assertFalse(File(sourceDir, "notes_encrypted.txt").exists(), "the source directory is not the output directory")
    }

    @Test
    fun decryptPgpFile_leavesNoEmptyOutputWhenTheKeyIsWrong() = runBlocking<Unit> {
        val source = File(localDir, "notes.txt").apply { writeText("secret") }
        val encrypted = assertIs<Outcome.Success<String>>(
            repository.encryptPgpFile(source.absolutePath, publicRingFile.ref(publicRing.publicKey))
        ).value

        val outcome = repository.decryptPgpFile(encrypted, secretRingFile.ref(publicRing.publicKey), "not-the-password")

        assertIs<Outcome.Error>(outcome)
        assertEquals(
            emptyList(),
            File(localDir, "crypt").listFiles().orEmpty().map { it.name }.filter { it.contains("decrypted") },
            "a failed decrypt left a placeholder that reads as a result",
        )
    }

    @Test
    fun encryptPgpFile_reportsAMissingSourceInsteadOfThrowing() = runBlocking<Unit> {
        val result = repository.encryptPgpFile(
            File(localDir, "no-such-file.txt").absolutePath,
            publicRingFile.ref(publicRing.publicKey),
        )

        assertIs<Outcome.Error>(result)
    }

    @Test
    fun deletePgpKey_acceptsAPreambleBeforeOneArmoredBlock() = runBlocking {
        publicRingFile.writeBytes("Key for Alice\n".toByteArray() + publicRingFile.readBytes())

        assertKeyFilesDeleted("a preamble accepted on import must not prevent deletion")
    }

    @Test
    fun deletePgpKey_acceptsHeaderlessBase64() = runBlocking {
        publicRingFile.writeBytes(Base64.getEncoder().encode(publicRing.encoded))

        assertKeyFilesDeleted("a complete Base64 ring without armor headers must be deletable")
    }

    @Test
    fun deletePgpKey_acceptsMarkerAndPaddingAroundTheRing() = runBlocking {
        val marker = byteArrayOf(0xca.toByte(), 3) + "PGP".toByteArray()
        val padding = byteArrayOf(0xd5.toByte(), 2, 0, 0)
        publicRingFile.writeBytes(marker + publicRing.encoded + padding)

        assertKeyFilesDeleted("marker and padding packets must not prevent deletion")
    }

    @Test
    fun deletePgpKey_refusesABrokenSecretS2kBesideAGoodPublicRing() = runBlocking {
        val primary = BCPGInputStream.wrap(secretRing.encoded.inputStream()).readPacket() as SecretKeyPacket
        val body = primary.encodedContents
        // The v4 S2K type follows the public material, usage octet and cipher id.
        body[primary.publicKeyPacket.encodedContents.size + 2] = 99
        BCPGOutputStream(secretRingFile.outputStream(), PacketTags.SECRET_KEY, body.size.toLong()).use { it.write(body) }

        assertDeleteRefusedWithoutChanges("a broken S2K must not hide the matching secret primary", secretRingFile)
    }

    @Test
    fun deletePgpKey_refusesSurplusBytesInsideAPublicPrimary() = runBlocking {
        val body = publicRing.publicKey.publicKeyPacket.encodedContents + byteArrayOf(1, 2, 3)
        BCPGOutputStream(publicRingFile.outputStream(), PacketTags.PUBLIC_KEY, body.size.toLong()).use { it.write(body) }

        assertDeleteRefusedWithoutChanges("unaccounted bytes inside the public packet must block deletion", publicRingFile)
    }

    @Test
    fun deletePgpKey_refusesASharedSecretFileBeforeDeletingThePublicRing() = runBlocking {
        writeMultiKeySecretFile(secretRingFile.name)

        assertDeleteRefusedWithoutChanges("a secret file shared with another key must prevent deletion")
    }

    @Test
    fun deletePgpKey_refusesASharedPublicFileBeforeDeletingTheSecretRing() = runBlocking {
        val other = otherKeyForDeletion().generatePublicKeyRing()
        publicRingFile.writeBytes(publicRing.encoded + other.encoded)

        assertDeleteRefusedWithoutChanges("a public file shared with another key must prevent deletion")
    }

    @Test
    fun deletePgpKey_refusesASecretRingHiddenBehindAnotherArmoredKey() = runBlocking {
        val secret = secretRingFile.readBytes()
        PgpKeys.savePublicKeyRingToFile(otherKeyForDeletion().generatePublicKeyRing(), secretRingFile.absolutePath)
        secretRingFile.appendBytes(secret)

        assertDeleteRefusedWithoutChanges("a secret ring behind another armored key must block deletion", secretRingFile)
    }

    @Test
    fun deletePgpKey_refusesATruncatedUserIdAfterTheSelectedPrimary() = runBlocking {
        val truncatedId = UserIDPacket("Incomplete").encoded.dropLast(1).toByteArray()
        publicRingFile.writeBytes(publicRing.publicKey.publicKeyPacket.encoded + truncatedId)

        assertDeleteRefusedWithoutChanges("a broken user ID must not hide its primary key", publicRingFile)
    }

    @Test
    fun deletePgpKey_refusesAnEncryptOnlyRsaPrimaryInTheSameCollection() = runBlocking {
        val rsa = PGPUtil.getDecoderStream(BundledDeveloperKey.ARMOR.byteInputStream()).use {
            BCPGInputStream.wrap(it).readPacket() as PublicKeyPacket
        }
        val other = PublicKeyPacket(4, PublicKeyAlgorithmTags.RSA_ENCRYPT, rsa.time, rsa.key)
        publicRingFile.writeBytes(publicRing.encoded + other.encoded)

        assertDeleteRefusedWithoutChanges("an encrypt-only primary must count as another key", publicRingFile)
    }

    @Test
    fun deletePgpKey_refusesLiteralDataAfterTheSelectedRing() = runBlocking {
        val literalData = byteArrayOf(0xcb.toByte(), 6, 'b'.code.toByte(), 0, 0, 0, 0, 0)
        publicRingFile.writeBytes(publicRing.encoded + literalData)

        assertDeleteRefusedWithoutChanges("deleting the ring must not discard a literal data packet", publicRingFile)
    }

    @Test
    fun deletePgpKey_removesARingWithAnUnknownSubkeyAlgorithm() = runBlocking {
        publicRingFile.writeBytes(binaryRingWithUnknownSubkey())

        assertKeyFilesDeleted("an unknown subkey still belongs to the selected primary")
    }

    @Test
    fun deletePgpKey_refusesATruncatedRingAfterTheSelectedRing() = runBlocking {
        publicRingFile.writeBytes(publicRing.encoded + byteArrayOf(0xc6.toByte(), 16, 4))

        assertDeleteRefusedWithoutChanges("a truncated public key packet after the selected ring must prevent deletion")
    }

    @Test
    fun deletePgpKey_refusesAnUnlistedSecondArmoredBlock() = runBlocking {
        PgpKeys.savePublicKeyRingToFile(otherKeyForDeletion().generatePublicKeyRing(), senderFile.absolutePath)
        publicRingFile.appendBytes(senderFile.readBytes())

        assertDeleteRefusedWithoutChanges("a second armored block after the listed key must prevent deletion")
    }

    private suspend fun assertDeleteRefusedWithoutChanges(message: String, refusedFile: File? = null) {
        val publicBytes = publicRingFile.readBytes()
        val secretBytes = secretRingFile.readBytes()

        val error = assertIs<Outcome.Error>(repository.deletePgpKey(publicRing.publicKey.keyID), message)
        assertEquals(PgpFailure.DeleteKeyPairFailure, error.cause, "the refusal must precede any deletion")
        if (refusedFile != null) assertTrue(refusedFile.name in error.message, "the refusal must name the unsafe file")

        assertFileUnchanged(publicRingFile, publicBytes)
        assertFileUnchanged(secretRingFile, secretBytes)
    }

    @Test
    fun deletePgpKey_leavesAnUnparseableFileAlone() = runBlocking {
        val unrelated = File(pgpUserDir, "holiday.png")
        val bytes = ByteArray(64) { it.toByte() }
        unrelated.writeBytes(bytes)

        assertKeyFilesDeleted("an unrelated file that cannot be parsed as a key ring must not block deletion")
        assertFileUnchanged(unrelated, bytes)
    }

    @Test
    fun deletePgpKey_removesACombinedFileAndASeparatePublicCopyOfTheSameKey() = runBlocking {
        writeCombinedRingFile(secretRingFile.name)

        assertKeyFilesDeleted("public and secret rings for the same key may be deleted together")
    }

    @Test
    fun deletePgpKey_preservesAnotherKeysPublicAndSecretFiles() = runBlocking {
        val other = otherKeyForDeletion()
        val otherPublic = File(pgpUserDir, "other_public_ring.asc")
        val otherSecret = File(pgpUserDir, "other_secret_ring.asc")
        PgpKeys.savePublicKeyRingToFile(other.generatePublicKeyRing(), otherPublic.absolutePath)
        PgpKeys.saveSecretKeyRingToFile(other.generateSecretKeyRing(), otherSecret.absolutePath)
        val publicBytes = otherPublic.readBytes()
        val secretBytes = otherSecret.readBytes()

        assertKeyFilesDeleted("another key in the directory must not block deletion")
        assertFileUnchanged(otherPublic, publicBytes)
        assertFileUnchanged(otherSecret, secretBytes)
    }

    private suspend fun assertKeyFilesDeleted(message: String) {
        assertIs<Outcome.Success<Unit>>(repository.deletePgpKey(publicRing.publicKey.keyID), message)
        assertFalse(publicRingFile.exists(), "deletion must remove the standalone public ring")
        assertFalse(secretRingFile.exists(), "deletion must remove the file containing the secret ring")
    }

    private fun assertFileUnchanged(file: File, bytes: ByteArray) {
        assertTrue(file.isFile, "deletion must preserve ${file.name}")
        assertContentEquals(bytes, file.readBytes(), "deletion must leave ${file.name} byte-for-byte unchanged")
    }

    private fun otherKeyForDeletion() = PgpKeys.createPgpKeyRingGenerator(
        userId = "Other <other@example.com>",
        algorithm = EDDSA,
        length = 256,
        expirationInSeconds = 0,
        password = "other-password",
        s2kCount = 0x60,
    )

    @Test
    fun deletePgpKey_reportsThePublicSurvivorWhenTheSecondDeleteFails() = runBlocking {
        val publicBytes = publicRingFile.readBytes()
        var attempts = 0
        val failing = repositoryWithDelete { file ->
            if (++attempts == 2) throw IOException("second delete failed")
            Files.delete(file.toPath())
        }

        val error = assertIs<Outcome.Error>(
            failing.deletePgpKey(publicRing.publicKey.keyID), "losing only the secret ring must be reported",
        )

        assertEquals(PgpFailure.PartialKeyDeletion, error.cause, "a partial deletion must be distinct")
        assertTrue(publicRingFile.name in error.message, "the message must name the surviving certificate")
        assertFalse(pgpUserDir.absolutePath in error.message, "the message must not disclose the directory")
        assertFalse(secretRingFile.exists(), "the secret ring must be deleted first")
        assertFileUnchanged(publicRingFile, publicBytes)
        val survivor = assertNotNull(failing.getKeys().singleOrNull(), "the surviving key must still be listed")
        assertEquals(publicRing.publicKey.keyID, survivor.publicKey.keyId, "the original certificate must remain")
        assertNull(survivor.secretKey, "the refreshed list must show a public-only key")
    }

    @Test
    fun deletePgpKey_stopsWithoutChangesWhenTheFirstDeleteFails() = runBlocking {
        val publicBytes = publicRingFile.readBytes()
        val secretBytes = secretRingFile.readBytes()
        val attempts = mutableListOf<File>()
        val failing = repositoryWithDelete { file ->
            attempts += file
            if (attempts.size == 1) throw IOException("first delete failed")
            Files.delete(file.toPath())
        }

        val error = assertIs<Outcome.Error>(
            failing.deletePgpKey(publicRing.publicKey.keyID), "the first failed deletion must be reported",
        )

        assertEquals(PgpFailure.DeleteKeyPairFailure, error.cause, "nothing was deleted")
        assertTrue(secretRingFile.name in error.message, "the failure must name the file that could not be deleted")
        assertEquals(listOf(secretRingFile), attempts, "deletion must stop at the first failure")
        assertFileUnchanged(publicRingFile, publicBytes)
        assertFileUnchanged(secretRingFile, secretBytes)
    }

    @Test
    fun deletePgpKey_acceptsAnEmptyRescanWhenTheLastFileWasAlreadyGone() = runBlocking {
        val deleting = repositoryWithDelete { file ->
            Files.delete(file.toPath())
            if (file == publicRingFile) throw java.nio.file.NoSuchFileException(file.name)
        }

        assertIs<Outcome.Success<Unit>>(
            deleting.deletePgpKey(publicRing.publicKey.keyID), "an empty rescan must confirm that the key is gone",
        )
        assertFalse(publicRingFile.exists(), "the public ring must be gone")
        assertFalse(secretRingFile.exists(), "the secret ring must be gone")
    }

    @Test
    fun deletePgpKey_reportsUncertaintyWhenTheRescanFailsAfterBothDeletes() = runBlocking {
        val deleting = repositoryWithDelete { file ->
            Files.delete(file.toPath())
            if (file == publicRingFile) Files.delete(pgpUserDir.toPath())
        }

        val error = assertIs<Outcome.Error>(
            deleting.deletePgpKey(publicRing.publicKey.keyID), "an unlistable directory cannot confirm deletion",
        )

        assertFalse(pgpUserDir.exists(), "both files must have been removed before the rescan")
        assertEquals(PgpFailure.PartialKeyDeletion, error.cause, "an unverified deletion must refresh the list")
        assertTrue("were deleted" in error.message, "the message must acknowledge the completed deletes")
        assertTrue("could not check" in error.message, "the message must explain the failed check")
        assertFalse("remains" in error.message, "a failed check cannot establish that part of the key remains")
    }

    @Test
    fun deletePgpKey_rescansForSurvivorsAfterEveryDeleteSucceeded() = runBlocking {
        val survivor = File(pgpUserDir, "another_copy.asc")
        val deleting = repositoryWithDelete { file ->
            if (file == publicRingFile) file.copyTo(survivor)
            Files.delete(file.toPath())
        }

        val error = assertIs<Outcome.Error>(
            deleting.deletePgpKey(publicRing.publicKey.keyID), "a new copy must prevent a success report",
        )

        assertEquals(PgpFailure.PartialKeyDeletion, error.cause, "the rescan must detect the remaining copy")
        assertTrue(survivor.name in error.message, "the message must name the copy found by the rescan")
    }

    private fun repositoryWithDelete(deleteFile: (File) -> Unit) = LocalPgpRepository(
        platform = FakePlatform(localDir),
        coroutinesContextFacade = DefaultContextFacade(),
        pgpClient = PgpClient(),
        userPreferences = userPreferences,
        pgpTransferService = FakeTransferService(),
        pgpPreferences = pgpPreferences,
        deleteFile = deleteFile,
    )

    @Test
    fun deletePgpKey_refusesAnUnreadableFileBeforeDeletingEitherRing() = runBlocking {
        val unreadable = publicRingFile.copyTo(File(pgpUserDir, "zzz_copy.asc"))
        val publicBytes = publicRingFile.readBytes()
        val secretBytes = secretRingFile.readBytes()
        try {
            if (!unreadable.setReadable(false, false) || unreadable.canRead()) return@runBlocking

            val error = assertIs<Outcome.Error>(
                repository.deletePgpKey(publicRing.publicKey.keyID), "an unreadable file must prevent deletion",
            )
            assertEquals(PgpFailure.DeleteKeyPairFailure, error.cause, "the inventory must fail before any deletion")
            assertTrue(unreadable.name in error.message, "the refusal must identify the unreadable file")
        } finally {
            unreadable.setReadable(true, true)
        }
        assertFileUnchanged(publicRingFile, publicBytes)
        assertFileUnchanged(secretRingFile, secretBytes)
        assertFileUnchanged(unreadable, publicBytes)
    }

    @Test
    fun deletePgpKey_leavesTempStagingFilesAlone() = runBlocking {
        val temp = File(pgpUserDir, "aaa_staged.9${DirectoryBundler.TEMP_FILE_SUFFIX}")
        PgpKeys.savePublicKeyRingToFile(publicRing, temp.absolutePath)
        val keyId = repository.getKeys().single().publicKey.keyId

        assertIs<Outcome.Success<Unit>>(repository.deletePgpKey(keyId))

        assertTrue(temp.exists(), "staging files belong to their writers, not the delete scan")
        assertFalse(publicRingFile.exists())
        assertFalse(secretRingFile.exists())
    }

    @Test
    fun importBundledDeveloperKey_writesTheKeyIntoAFreshAccountDirAndListsItPublicOnly() = runBlocking {
        // Fresh account: no pgp dir at all yet — the import must create it (importPgpFile parity).
        pgpUserDir.deleteRecursively()

        val outcome = repository.importBundledDeveloperKey(force = false)

        assertEquals(true, assertIs<Outcome.Success<Boolean>>(outcome).value)
        assertEquals(BundledDeveloperKey.ARMOR, developerKeyFile.readText())

        val pair = repository.getKeys().single()
        assertEquals(BundledDeveloperKey.FINGERPRINT, pair.publicKey.fingerprint)
        assertEquals(PgpKeyType.Public, pair.publicKey.type)
        assertNull(pair.secretKey, "the bundled developer key must never come with a secret half")
        // Encrypt-to-developer availability: the certify-only primary carries an encryption subkey.
        assertTrue(pair.publicKey.isEncryptionKey || pair.publicKey.subKeys.any { it.isEncryptionKey })
        assertTrue("alice" in pgpPreferences.developerKeyImportedFor)
    }

    @Test
    fun importBundledDeveloperKey_secondCallIsAnAlreadyImportedSkip() = runBlocking {
        assertEquals(true, assertIs<Outcome.Success<Boolean>>(repository.importBundledDeveloperKey(force = false)).value)

        val second = repository.importBundledDeveloperKey(force = false)

        assertEquals(false, assertIs<Outcome.Success<Boolean>>(second).value)
        assertTrue(developerKeyFile.exists())
    }

    @Test
    fun importBundledDeveloperKey_deletionIsFinalForAutoImportButForceReimports() = runBlocking {
        repository.importBundledDeveloperKey(force = false)
        check(developerKeyFile.delete())

        // The user deleted the key: the once-per-account flag stays set, auto never resurrects it.
        val auto = repository.importBundledDeveloperKey(force = false)
        assertEquals(false, assertIs<Outcome.Success<Boolean>>(auto).value)
        assertFalse(developerKeyFile.exists())

        // The explicit menu action does re-import.
        val forced = repository.importBundledDeveloperKey(force = true)
        assertEquals(true, assertIs<Outcome.Success<Boolean>>(forced).value)
        assertEquals(BundledDeveloperKey.ARMOR, developerKeyFile.readText())
    }

    @Test
    fun importBundledDeveloperKey_refusesToOverwriteAForeignKeyAtTheDeveloperFileName() = runBlocking<Unit> {
        // Sync copies whatever a peer had under this name; neither auto nor force import may
        // destroy key material that is not the developer key.
        val foreignContent = writeForeignDeveloperKeyFile()

        val auto = repository.importBundledDeveloperKey(force = false)
        assertEquals(PgpFailure.ImportKeyFailure, assertIs<Outcome.Error>(auto).cause)

        val forced = repository.importBundledDeveloperKey(force = true)
        assertEquals(PgpFailure.ImportKeyFailure, assertIs<Outcome.Error>(forced).cause)

        assertEquals(foreignContent, developerKeyFile.readText(), "the occupant must stay intact")
        assertTrue(pgpPreferences.developerKeyImportedFor.isEmpty())
    }

    @Test
    fun importBundledDeveloperKey_treatsASyncedDeveloperKeyAsAlreadyImported() = runBlocking {
        // A peer synced the developer key here before this device's own auto-import ran.
        developerKeyFile.writeText(BundledDeveloperKey.ARMOR)

        val auto = repository.importBundledDeveloperKey(force = false)

        assertEquals(false, assertIs<Outcome.Success<Boolean>>(auto).value)
        assertTrue("alice" in pgpPreferences.developerKeyImportedFor)
        assertEquals(BundledDeveloperKey.ARMOR, developerKeyFile.readText())

        // The explicit action may still refresh the developer key's own file.
        val forced = repository.importBundledDeveloperKey(force = true)
        assertEquals(true, assertIs<Outcome.Success<Boolean>>(forced).value)
    }

    @Test
    fun importDeveloperKey_refusesWhenTheFingerprintDoesNotMatchThePin() = runBlocking<Unit> {
        // Tamper guard, exercised through the internal seam: same armor, wrong pin. Nothing may
        // be written and the once-per-account flag must NOT be recorded.
        val outcome = repository.importDeveloperKey(
            force = true,
            armor = BundledDeveloperKey.ARMOR,
            pinnedFingerprint = "0000000000000000000000000000000000000000",
        )

        assertEquals(PgpFailure.ImportKeyFailure, assertIs<Outcome.Error>(outcome).cause)
        assertFalse(developerKeyFile.exists())
        assertTrue(pgpPreferences.developerKeyImportedFor.isEmpty())
    }

    @Test
    fun importDeveloperKey_refusesArmorThatCarriesASecretRingEvenWithAMatchingPin() = runBlocking<Unit> {
        // Defense in depth: even a blob whose primary fingerprint matches is refused when it is
        // not exactly one public key ring — a secret ring must never install through this path.
        val armoredSecretRing = secretRingFile.readText()
        val itsOwnFingerprint = secretRing.secretKey.publicKey.fingerprint
            .joinToString("") { byte -> String.format("%02X", byte) }

        val outcome = repository.importDeveloperKey(
            force = true,
            armor = armoredSecretRing,
            pinnedFingerprint = itsOwnFingerprint,
        )

        assertEquals(PgpFailure.ImportKeyFailure, assertIs<Outcome.Error>(outcome).cause)
        assertFalse(developerKeyFile.exists())
        assertTrue(pgpPreferences.developerKeyImportedFor.isEmpty())
    }

    private fun writeCombinedRingFile(name: String) {
        File(pgpUserDir, name).outputStream().use { out ->
            publicRing.encode(out)
            secretRing.encode(out)
        }
    }

    /** A ring whose only key is a GNU-dummy stub: valid packets, no actual secret material. */
    private fun writeGnuDummySecretRing(name: String) {
        val dummyPacket = SecretKeyPacket(
            secretRing.secretKey.publicKey.publicKeyPacket,
            SymmetricKeyAlgorithmTags.NULL,
            SecretKeyPacket.USAGE_SHA1,
            S2K.gnuDummyS2K(S2K.GNUDummyParams.divertToCard()),
            null,
            null,
        )
        File(pgpUserDir, name).outputStream().use { out ->
            BCPGOutputStream(out).use { it.writePacket(dummyPacket) }
        }
    }

    /** A DIFFERENT key's valid public ring at the developer key's file name; returns its content. */
    private fun writeForeignDeveloperKeyFile(): String {
        val otherGenerator = PgpKeys.createPgpKeyRingGenerator(
            userId = "Other User <other@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "other-password",
        )
        PgpKeys.savePublicKeyRingToFile(otherGenerator.generatePublicKeyRing(), developerKeyFile.absolutePath)
        return developerKeyFile.readText()
    }

    @Test
    fun verifyClearSignature_returnsTheSignedTextForPastedTextAndFiles() = runBlocking<Unit> {
        val chosen = publicRingFile.ref(publicRing.publicKey)
        val text = "first line\n- second line"
        val signed = assertIs<Outcome.Success<String>>(
            repository.clearSign(text, secretRingFile.ref(secretRing.publicKey), "test-password"),
        ).value
        val file = File(localDir, "message.asc").apply { writeText(signed) }

        val pasted = assertIs<Outcome.Success<PgpVerifiedText>>(repository.verifyClearSignature(signed, chosen)).value
        val opened = assertIs<Outcome.Success<PgpVerifiedText>>(repository.verifyClearSignatureFile(file.absolutePath, chosen)).value
        assertEquals(text, pasted.text)
        assertEquals(chosen.primaryFingerprint, pasted.signature.primaryFingerprint)
        assertEquals(pasted, opened)
    }

    @Test
    fun verifyClearSignature_checksTheChosenCertificateAgainstTheAccountsCopies() = runBlocking<Unit> {
        val chosen = publicRingFile.ref(publicRing.publicKey)
        val signed = assertIs<Outcome.Success<String>>(
            repository.clearSign("account text", secretRingFile.ref(secretRing.publicKey), "test-password"),
        ).value

        val verified = assertIs<Outcome.Success<PgpVerifiedText>>(repository.verifyClearSignature(signed, chosen)).value
        assertEquals(chosen.primaryFingerprint, verified.signature.primaryFingerprint)

        // A revoked copy of the same certificate, in another file of the account.
        val primary = publicRing.publicKey
        val privateKey = secretRing.secretKey.extractPrivateKey(
            BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build("test-password".toCharArray()),
        )
        val revocation = PGPSignatureGenerator(BcPGPContentSignerBuilder(primary.algorithm, HashAlgorithmTags.SHA512), primary)
            .apply { init(PGPSignature.KEY_REVOCATION, privateKey) }
            .generateCertification(primary)
        val revoked = PGPPublicKeyRing.insertPublicKey(publicRing, PGPPublicKey.addCertification(primary, revocation))
        PgpKeys.savePublicKeyRingToFile(revoked, File(pgpUserDir, "revoked_copy.asc").absolutePath)

        val error = assertIs<Outcome.Error>(repository.verifyClearSignature(signed, chosen))
        assertEquals(PgpFailure.SignerKeyInvalid, error.cause)
        assertEquals("The key that signed this message has been revoked.", error.message)
    }

    private fun writeMultiKeySecretFile(name: String) {
        val otherGenerator = PgpKeys.createPgpKeyRingGenerator(
            userId = "Other User <other@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = "other-password",
        )
        File(pgpUserDir, name).outputStream().use { out ->
            secretRing.encode(out)
            otherGenerator.generateSecretKeyRing().encode(out)
        }
    }

    private companion object {
        /** Enough that missing a short lock hold every time stops being plausible. */
        const val PROBE_ATTEMPTS = 8

        const val UNKNOWN_ALGORITHM_ID = 100
        const val COMMENTED_USER_ID = "Test User <test@example.com> (work)"
    }

}
