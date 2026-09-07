package ai.passman.keystore

import ai.passman.crypto.io.ArtifactDirectoryLock
import ai.passman.crypto.vault.IdentityStorePassword
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.keystore.model.Keystore
import ai.passman.crypto.io.ArtifactDirectoryBusyException
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Every write into `keystore/<user>/` takes the artifact-directory lock.
 *
 * The lock itself is covered by `ArtifactDirectoryLockTest`, and `ArtifactWriterExclusionTest` covers
 * `unbundle`'s half. What is left, and what actually rots, is whether each *call site* still takes
 * it — a future edit that restructures one of these methods can drop the wrap without breaking any
 * behavioural test, because the race it reopens needs a concurrent sync to show.
 *
 * Asserted by taking the lock from the test thread and catching the call parked on it, with the
 * directory unchanged while it parks — that second half is what says the lock it is waiting on is
 * this one. Not "did not finish within N seconds", which an RSA keygen satisfies whether or not it
 * ever asked for the lock.
 */
class JvmKeyStoreClientArtifactLockTest {
    private val client = JvmKeyStoreClient()
    private lateinit var tempDir: File
    private lateinit var keystoreDir: File

    @BeforeTest
    fun setUp() {
        tempDir = Files.createTempDirectory("jvm-keystore-artifact-lock-test").toFile()
        keystoreDir = File(tempDir, "keystore${File.separator}alice").apply { mkdirs() }
    }

    @AfterTest
    fun tearDown() {
        tempDir.deleteRecursively()
    }

    @Test
    fun createKeyStoreTakesTheArtifactLock() {
        assertParksOnTheArtifactLock("createKeyStore") {
            client.createKeyStore(
                keystoreType = KeyStoreType.PKCS12,
                keystorePath = keystoreDir.absolutePath,
                keystoreName = "work.pfx",
                keystorePassword = PASSWORD,
                initialKey = null,
            ).getOrThrow()
        }
    }

    @Test
    fun addKeystoreKeyTakesTheArtifactLock() {
        val keystore = existingKeystore()
        assertParksOnTheArtifactLock("addKeystoreKey") {
            client.addKeystoreKey(keystore, "added", PASSWORD, KeystoreKeyAlgorithm.AES)
        }
    }

    @Test
    fun deleteKeyStoreKeyTakesTheArtifactLock() {
        val keystore = existingKeystore(initialKey = KeystoreKey("main", PASSWORD, KeystoreKeyAlgorithm.AES))
        assertParksOnTheArtifactLock("deleteKeyStoreKey") {
            client.deleteKeyStoreKey(keystore, "main")
        }
    }

    @Test
    fun deleteKeystoreTakesTheArtifactLock() {
        val keystore = existingKeystore()
        assertParksOnTheArtifactLock("deleteKeystore") { client.deleteKeystore(keystore) }
    }

    @Test
    fun changeKeystorePasswordTakesTheArtifactLock() {
        existingKeystore(initialKey = KeystoreKey("main", PASSWORD, KeystoreKeyAlgorithm.AES))
        assertParksOnTheArtifactLock("changeKeystorePassword") {
            client.changeKeystorePassword(
                keystorePath = keystoreDir.absolutePath,
                keystoreName = "work.pfx",
                keystoreType = KeyStoreType.PKCS12,
                oldPassword = PASSWORD,
                newPassword = "a-new-password",
            )
        }
    }

    /**
     * The identity-store path, which is the one that takes **both** locks.
     *
     * It matters most here. `commitIdentityStore` already held `IdentityStoreLock`; the artifact lock
     * had to go *outside* it, and getting that backwards is the deadlock the whole audit was about.
     * If a future edit moves the artifact lock inside `IdentityStoreLock`, this test still passes —
     * ordering cannot be observed from here — but it does catch the wrap being dropped entirely,
     * which is the likelier regression.
     */
    @Test
    fun createIdentityKeyStoreTakesTheArtifactLock() =
        assertParksOnTheArtifactLock("createIdentityKeyStore") {
            client.createIdentityKeyStore(
                keystorePath = keystoreDir.absolutePath,
                keystoreName = KeystoreClient.identityStoreName("alice"),
                keystorePassword = IdentityStorePassword.unsafeNotFromKeyring(PASSWORD),
                keyAlias = "identity",
            )
        }

    /**
     * A busy directory is a failed `Result`, not an escaping exception.
     *
     * `addKeystoreKey` reports failure through `Result`, and the lock can refuse when the budget runs
     * out. Taken outside the `runCatching` — which is where the wrap first went — that refusal is
     * thrown at callers who are only prepared for a failed `Result`:
     * `LocalKeystoreRepository.updateKeystore` does not catch, and `AddKeystoreKeyViewModel` calls it
     * from a bare `viewModelScope.launch`. A sync holding the lock past its budget was then a crash
     * on the Add Key button rather than the error the contract promises.
     *
     * This test waits out the real budget, which is the only honest way to reach the path: the
     * production call site takes the default, and a shorter one would be testing a different code
     * path from the one that crashes.
     */
    @Test
    fun addKeystoreKeyReportsABusyDirectoryAsAFailedResult() {
        val keystore = existingKeystore()
        val holderHasIt = CountDownLatch(1)
        val holderMayRelease = CountDownLatch(1)
        val holder = thread {
            ArtifactDirectoryLock.withLock(keystoreDir) {
                holderHasIt.countDown()
                holderMayRelease.await(2, TimeUnit.MINUTES)
            }
        }
        assertTrue(holderHasIt.await(30, TimeUnit.SECONDS), "the holder must get the lock first")

        val result = runCatching {
            client.addKeystoreKey(keystore, "added", PASSWORD, KeystoreKeyAlgorithm.AES)
        }

        holderMayRelease.countDown()
        holder.join(TimeUnit.SECONDS.toMillis(60))

        val returned = assertNotNull(
            result.getOrNull(),
            "addKeystoreKey must return, not throw, when the artifact directory is busy",
        )
        assertTrue(returned.isFailure, "and what it returns must be a failed Result")
        assertIs<ArtifactDirectoryBusyException>(
            returned.exceptionOrNull(),
            "carrying the busy reason, so a caller can tell it from a keystore error",
        )
    }

    private fun existingKeystore(initialKey: KeystoreKey? = null): Keystore =
        client.createKeyStore(
            keystoreType = KeyStoreType.PKCS12,
            keystorePath = keystoreDir.absolutePath,
            keystoreName = "work.pfx",
            keystorePassword = PASSWORD,
            initialKey = initialKey,
        ).getOrThrow()

    private fun assertParksOnTheArtifactLock(name: String, call: () -> Unit) {
        val holderHasIt = CountDownLatch(1)
        val holderMayRelease = CountDownLatch(1)
        val holder = thread {
            ArtifactDirectoryLock.withLock(keystoreDir) {
                holderHasIt.countDown()
                holderMayRelease.await(2, TimeUnit.MINUTES)
            }
        }
        assertTrue(holderHasIt.await(30, TimeUnit.SECONDS), "the holder must get the lock first")

        val before = artifactDirectoryContents()
        val failure = AtomicReference<Throwable?>(null)
        val worker = thread { runCatching { call() }.onFailure { failure.set(it) } }
        val parked = awaitParkedOnTheArtifactLock(worker)
        // An ArtifactDirectoryLock frame is also on the stack of a call that took some *other*
        // directory's lock - keystore/ rather than keystore/alice/ - and is running its block.
        val whileParked = artifactDirectoryContents()
        holderMayRelease.countDown()
        holder.join(TimeUnit.SECONDS.toMillis(60))
        worker.join(TimeUnit.SECONDS.toMillis(60))

        assertTrue(
            parked,
            "$name must wait for the artifact-directory lock before it writes; the worker never " +
                "entered ArtifactDirectoryLock while this thread held it",
        )
        assertEquals(before, whileParked, "$name wrote into keystore/alice/ while this thread held it")
        // Without this half the test is satisfied by a call that parks and then never comes back.
        assertFalse(worker.isAlive, "$name must complete once the lock is released")
        assertNull(failure.get(), "$name failed after the lock was released: ${failure.get()}")
    }

    private fun artifactDirectoryContents(): Map<String, List<Byte>> =
        keystoreDir.listFiles().orEmpty().associate { it.name to it.readBytes().toList() }

    private fun awaitParkedOnTheArtifactLock(worker: Thread): Boolean {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(PARK_OBSERVATION_SECONDS)
        while (System.nanoTime() < deadline) {
            if (worker.stackTrace.any { it.className == ArtifactDirectoryLock::class.java.name }) {
                return true
            }
            if (!worker.isAlive) return false
            Thread.sleep(PARK_POLL_MS)
        }
        return false
    }

    private companion object {
        const val PARK_OBSERVATION_SECONDS = 30L
        const val PARK_POLL_MS = 5L

        const val PASSWORD = "artifact-lock-test-password"
    }
}
