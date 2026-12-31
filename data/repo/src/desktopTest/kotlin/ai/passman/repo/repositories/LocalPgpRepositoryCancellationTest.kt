package ai.passman.repo.repositories

import ai.passman.crypto.io.DurableFiles
import ai.passman.crypto.io.DurableWriter
import ai.passman.domain.base.DefaultContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.repository.PgpPreferences
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.keys.model.EDDSA
import ai.passman.pgp.service.PgpClient
import ai.passman.pgp.utils.PgpKeys
import ai.passman.platform.transfer.PgpTransferService
import ai.passman.repo.Platform
import ai.passman.repo.withStagedOutputFile
import java.io.File
import java.io.OutputStream
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.bouncycastle.openpgp.PGPPublicKey

/**
 * A file operation the screen has cancelled or superseded must not leave its output behind.
 *
 * The PGP work itself is synchronous, so cancelling the coroutine cannot stop it: these tests hold
 * a real run at a point the test controls, cancel it, let the work finish, and then read the real
 * output directory.
 */
class LocalPgpRepositoryCancellationTest {
    private lateinit var localDir: File
    private lateinit var documents: File
    private lateinit var output: File
    private lateinit var secretRef: PgpKeyRef
    private lateinit var publicRef: PgpKeyRef
    private val password = "test-password"
    private val plaintext = "cancelled plaintext\n"

    /** Lets the test hold one run, and know when it is being held. */
    private class Gate {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        private val armed = AtomicBoolean(true)

        /** Holds the first caller only. Later runs pass straight through. */
        fun holdFirst() {
            if (!armed.getAndSet(false)) return
            entered.countDown()
            check(release.await(30, TimeUnit.SECONDS)) { "the test never released the held run" }
        }

        fun awaitEntered() = check(entered.await(30, TimeUnit.SECONDS)) { "the run never reached the gate" }
    }

    /** Finishes the durable write, then holds: the output exists by the time the run is cancelled. */
    private class HeldAfterWrite(private val gate: Gate) : DurableWriter {
        override fun write(target: File, onTempCreated: (File) -> Unit, block: (OutputStream) -> Unit) {
            DurableFiles.write(target, onTempCreated, block)
            gate.holdFirst()
        }
    }

    private class TestPlatform(private val localPath: File, private val gate: Gate? = null) : Platform() {
        override fun getLocalPath(): String = localPath.absolutePath

        // Called on the IO thread inside the operation; holding it models a run that is still busy.
        override fun cryptOutputPath(sourcePath: String): String {
            gate?.holdFirst()
            return super.cryptOutputPath(sourcePath)
        }
    }

    private class FakePreferences : UserPreferences {
        override suspend fun getUser(): AppUser = AppUser.LoggedIn("alice", Password("password", "salt"))
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId(): String = "pgp-cancellation-test"
        override suspend fun clear() = Unit
    }

    private class FakePgpPreferences : PgpPreferences {
        override suspend fun getPgpKeyList(): List<PgpKey> = emptyList()
        override suspend fun addPgpKey(pgpKey: PgpKey) = Unit
        override suspend fun addPgpKeys(pgpKeys: List<PgpKey>) = Unit
        override suspend fun getPreferredSigningKeyFingerprint(userName: String): String? = null
        override suspend fun setPreferredSigningKeyFingerprint(userName: String, fingerprint: String) = Unit
        override suspend fun isDeveloperKeyImported(userName: String): Boolean = true
        override suspend fun setDeveloperKeyImported(userName: String) = Unit
    }

    private class FakeTransferService : PgpTransferService {
        override suspend fun transferPgpBundle(
            decryptedBundleBytes: ByteArray,
            fileName: String,
            device: TrustedDevice,
            port: Int,
        ): Outcome<Unit> = Outcome.Success(Unit)

        override suspend fun pullPgpBundle(device: TrustedDevice, port: Int): Outcome<ByteArray> =
            Outcome.Success(ByteArray(0))
    }

    private fun repository(
        platform: Platform = TestPlatform(localDir),
        client: PgpClient = PgpClient(),
        durable: DurableWriter = DurableFiles,
    ) =
        LocalPgpRepository(
            platform = platform,
            coroutinesContextFacade = DefaultContextFacade(),
            pgpClient = client,
            userPreferences = FakePreferences(),
            pgpTransferService = FakeTransferService(),
            pgpPreferences = FakePgpPreferences(),
            durable = durable,
        )

    private fun File.ref(key: PGPPublicKey) = PgpKeyRef(absolutePath, key.fingerprint.joinToString("") { "%02X".format(it) })

    @BeforeTest
    fun setUp() {
        localDir = Files.createTempDirectory("pgp-cancellation-test").toFile()
        documents = File(localDir, "documents").apply { mkdirs() }
        output = File(localDir, Platform.CRYPT_OUTPUT_DIR)
        val keys = File(localDir, "pgp/alice").apply { mkdirs() }
        val generator = PgpKeys.createPgpKeyRingGenerator(
            userId = "Test User <test@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = password,
            s2kCount = 0x60,
        )
        val secret = File(keys, "key_secret_ring.asc")
        val public = File(keys, "key_public_ring.asc")
        val secretRing = generator.generateSecretKeyRing()
        PgpKeys.saveSecretKeyRingToFile(secretRing, secret.absolutePath)
        PgpKeys.savePublicKeyRingToFile(generator.generatePublicKeyRing(), public.absolutePath)
        secretRef = secret.ref(secretRing.publicKey)
        publicRef = public.ref(secretRing.publicKey)
    }

    @AfterTest
    fun tearDown() {
        localDir.deleteRecursively()
    }

    private fun encryptedDocument(): File {
        val armored = assertIs<Outcome.Success<String>>(PgpClient().encryptPgpMessage(plaintext, publicRef)).value
        return File(documents, "message.asc").apply { writeText(armored) }
    }

    private fun plainDocument(): File = File(documents, "notes.txt").apply { writeText(plaintext) }

    private fun outputs(): List<String> = output.listFiles().orEmpty().map { it.name }.sorted()

    private fun stageDocument(isCurrent: () -> Boolean) = withStagedOutputFile(
        sourcePath = plainDocument().path,
        outputDirectory = output,
        appendName = "decrypted",
        isCurrent = isCurrent,
        published = { _, target -> target.absolutePath },
    ) { staging ->
        staging.writeText(plaintext)
        Outcome.Success(staging.absolutePath)
    }

    @Test
    fun `a run superseded after the first check leaves no output or staging file`() {
        var checks = 0

        assertFailsWith<CancellationException> { stageDocument { ++checks == 1 } }

        assertEquals(emptyList(), outputs())
    }

    // Guard: the final name and its contents must still reach the caller on success.
    @Test
    fun `a run that stays current publishes exactly one staged file`() {
        val result = stageDocument { true }

        val published = File(assertIs<Outcome.Success<String>>(result).value)
        assertEquals(listOf("notes_decrypted.txt"), outputs())
        assertEquals(File(output, "notes_decrypted.txt").canonicalFile, published.canonicalFile)
        assertEquals(plaintext, published.readText())
    }

    /** Start [operation], wait until it is held, cancel it, then let it run to the end. */
    private fun cancelWhileHeld(gate: Gate, operation: suspend () -> Unit) = runBlocking {
        val job = launch(Dispatchers.Default) { operation() }
        gate.awaitEntered()
        job.cancel()
        gate.release.countDown()
        // The synchronous work cannot be interrupted, so this waits for it to finish.
        job.join()
    }

    @Test
    fun `a private export cancelled after the durable write discards the copy`() {
        val gate = Gate()
        val repository = repository(durable = HeldAfterWrite(gate))
        val keyId = PgpKeys.loadSecretKeyRing(secretRef.path).publicKey.keyID

        cancelWhileHeld(gate) { repository.getSecretKeyPath(keyId, password) }

        assertTrue(output.walkTopDown().none { it.isFile }, "the cancelled export left a secret copy behind")
    }

    @Test
    fun `a decryption cancelled after its output was written publishes nothing`() {
        val gate = Gate()
        val source = encryptedDocument()
        val repository = repository(client = PgpClient(HeldAfterWrite(gate)))

        cancelWhileHeld(gate) { repository.decryptPgpFile(source.path, secretRef, password) }

        assertEquals(emptyList(), outputs(), "the cancelled run left output behind")
        assertEquals(listOf(source.name), documents.list().orEmpty().toList())
    }

    @Test
    fun `a clear-sign cancelled while still running publishes nothing`() {
        val gate = Gate()
        val source = plainDocument()
        val repository = repository(platform = TestPlatform(localDir, gate))

        cancelWhileHeld(gate) { repository.clearSignFile(source.path, secretRef, password) }

        assertEquals(emptyList(), outputs(), "the cancelled run left output behind")
        assertEquals(listOf(source.name), documents.list().orEmpty().toList())
    }

    @Test
    fun `a superseded decryption leaves only the newer result, under the plain name`() {
        val gate = Gate()
        val source = encryptedDocument()
        val repository = repository(client = PgpClient(HeldAfterWrite(gate)))

        val newer = runBlocking {
            val first = launch(Dispatchers.Default) { repository.decryptPgpFile(source.path, secretRef, password) }
            gate.awaitEntered()
            first.cancel()
            // The replacement runs to completion while the superseded one is still held.
            val second = async(Dispatchers.Default) { repository.decryptPgpFile(source.path, secretRef, password) }.await()
            gate.release.countDown()
            first.join()
            second
        }

        val published = File(assertIs<Outcome.Success<PgpDecryption>>(newer).value.output)
        assertEquals(listOf("message_decrypted.asc"), outputs())
        assertEquals(File(output, "message_decrypted.asc").canonicalPath, published.canonicalPath)
        assertEquals(plaintext, published.readText())
    }

    @Test
    fun `an uncancelled decryption still publishes its output and nothing else`() {
        val source = encryptedDocument()

        val result = runBlocking { repository().decryptPgpFile(source.path, secretRef, password) }

        val published = File(assertIs<Outcome.Success<PgpDecryption>>(result).value.output)
        assertEquals(File(output, "message_decrypted.asc").canonicalPath, published.canonicalPath)
        assertEquals(plaintext, published.readText())
        assertEquals(listOf("message_decrypted.asc"), outputs())
    }

    @Test
    fun `an uncancelled clear-sign still publishes its output and nothing else`() {
        val source = plainDocument()

        val result = runBlocking { repository().clearSignFile(source.path, secretRef, password) }

        val published = File(assertIs<Outcome.Success<String>>(result).value)
        assertEquals(File(output, "notes_signed.txt").canonicalPath, published.canonicalPath)
        assertTrue(published.readText().startsWith("-----BEGIN PGP SIGNED MESSAGE-----"))
        assertEquals(listOf("notes_signed.txt"), outputs())
        assertEquals(plaintext, source.readText(), "signing changed the source document")
    }
}
