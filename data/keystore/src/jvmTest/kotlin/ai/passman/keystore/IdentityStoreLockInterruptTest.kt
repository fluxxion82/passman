package ai.passman.keystore

import ai.passman.logging.KLogger
import ai.passman.logging.Logger
import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** An interrupt is a cancellation: both waits must unwind raw, flag restored, channel closed. */
class IdentityStoreLockInterruptTest {
    private lateinit var folder: File

    @BeforeTest
    fun setUp() {
        folder = Files.createTempDirectory("identity-store-lock-interrupt").toFile()
    }

    @AfterTest
    fun tearDown() {
        folder.deleteRecursively()
    }

    @Test
    fun interruptingTheFileLockWaitReleasesTheChannelAndRestoresTheFlag() {
        val lockFile = File(folder, KeystoreClient.identityStoreLockName(KEYSTORE_NAME))
        FileChannel.open(
            lockFile.toPath(),
            StandardOpenOption.CREATE,
            StandardOpenOption.WRITE,
        ).use { outsiderChannel ->
            val outsider = outsiderChannel.tryLock()
            assertNotNull(outsider, "precondition: the file lock must be held from outside the registry")
            try {
                val failure = AtomicReference<Throwable>()
                val flagAtCatch = AtomicBoolean(false)
                // The waiter announces itself from inside the retry loop, after its first failed
                // tryLock and before its first sleep. Counting down on the waiter's own thread is
                // also what publishes the channel it opened a few lines earlier.
                val inRetryLoop = CountDownLatch(1)
                val sink = MessageSink(inRetryLoop) { it.contains(lockFile.name) && it.contains("is held") }
                KLogger.registerLoggers(sink)
                val waiter = thread {
                    try {
                        IdentityStoreLock.withLock(folder, KEYSTORE_NAME) { }
                    } catch (thrown: Throwable) {
                        failure.set(thrown)
                        flagAtCatch.set(Thread.currentThread().isInterrupted)
                    }
                }
                try {
                    assertTrue(
                        inRetryLoop.await(30, TimeUnit.SECONDS),
                        "the waiter never reached the file-lock retry loop",
                    )
                } finally {
                    KLogger.unregisterLoggers(sink)
                }
                waiter.interrupt()
                waiter.join(TimeUnit.SECONDS.toMillis(30))

                assertEquals(
                    InterruptedException::class,
                    failure.get()?.let { it::class },
                    "an interrupted wait must surface as a raw InterruptedException, not as Busy",
                )
                assertTrue(flagAtCatch.get(), "the interrupt flag must be restored before unwinding")
                assertNull(channelOf(lockFile), "the channel must be closed and cleared on the way out")
                assertNull(fileLockOf(lockFile), "no file lock may be left recorded")
            } finally {
                outsider.release()
            }
        }

        var reacquired = false
        IdentityStoreLock.withLock(folder, KEYSTORE_NAME) { reacquired = true }
        assertTrue(reacquired, "an interrupted acquire must not leave the lock unusable")
    }

    @Test
    fun interruptingTheMonitorWaitRestoresTheFlagAndThrowsRaw() {
        val holderHasIt = CountDownLatch(1)
        val holderMayRelease = CountDownLatch(1)
        val holder = thread {
            IdentityStoreLock.withLock(folder, KEYSTORE_NAME) {
                holderHasIt.countDown()
                holderMayRelease.await(2, TimeUnit.MINUTES)
            }
        }
        assertTrue(holderHasIt.await(30, TimeUnit.SECONDS), "the holder must get the lock first")

        val failure = AtomicReference<Throwable>()
        val flagAtCatch = AtomicBoolean(false)
        val contender = thread {
            try {
                IdentityStoreLock.withLock(folder, KEYSTORE_NAME) { }
            } catch (thrown: Throwable) {
                failure.set(thrown)
                flagAtCatch.set(Thread.currentThread().isInterrupted)
            }
        }

        Thread.sleep(100)
        contender.interrupt()
        contender.join(TimeUnit.SECONDS.toMillis(30))

        holderMayRelease.countDown()
        holder.join(TimeUnit.SECONDS.toMillis(60))

        assertEquals(
            InterruptedException::class,
            failure.get()?.let { it::class },
            "an interrupt on the monitor must surface raw, not as Busy",
        )
        assertTrue(flagAtCatch.get(), "the interrupt flag must be restored before unwinding")
    }

    private fun channelOf(lockFile: File) = stateField(lockFile, "channel")

    private fun fileLockOf(lockFile: File) = stateField(lockFile, "fileLock")

    @Suppress("UNCHECKED_CAST")
    private fun stateField(lockFile: File, name: String): Any? {
        val statesField = IdentityStoreLock::class.java.getDeclaredField("states").apply { isAccessible = true }
        val states = statesField.get(IdentityStoreLock) as ConcurrentHashMap<String, Any>
        val state = states[lockFile.canonicalPath] ?: return null
        val field = state::class.java.getDeclaredField(name).apply { isAccessible = true }
        return field.get(state)
    }

    /** Counts down the moment [IdentityStoreLock] logs a line the test is waiting for. */
    private class MessageSink(
        private val latch: CountDownLatch,
        private val matches: (String) -> Boolean,
    ) : Logger {
        override fun log(
            priority: Logger.Priority,
            explicitTag: String?,
            inferredTag: String,
            message: String?,
            throwable: Throwable?,
            properties: Map<String, String>?,
        ) {
            if (message != null && matches(message)) latch.countDown()
        }
    }

    private companion object {
        const val KEYSTORE_NAME = "identity.pfx"
    }
}
