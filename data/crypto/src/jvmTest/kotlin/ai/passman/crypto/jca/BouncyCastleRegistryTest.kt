package ai.passman.crypto.jca

import java.security.KeyStore
import java.security.Security
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import org.bouncycastle.jce.provider.BouncyCastleProvider

/**
 * The provider list is process-global, and three places used to mutate it with nothing holding them
 * apart while a fourth set of call sites resolved `"BC"` by name.
 */
class BouncyCastleRegistryTest {

    @BeforeTest
    fun setUp() = BouncyCastleRegistry.ensureRegistered()

    @AfterTest
    fun tearDown() = BouncyCastleRegistry.ensureRegistered()

    @Test
    fun `demoted removes bouncy castle and puts it back at the front`() {
        BouncyCastleRegistry.demoted {
            assertNull(
                Security.getProvider(BouncyCastleProvider.PROVIDER_NAME),
                "the whole point of demoting is that SUN's PBE wins while the block runs",
            )
        }

        assertNotNull(Security.getProvider(BouncyCastleProvider.PROVIDER_NAME))
        assertEquals(
            BouncyCastleProvider.PROVIDER_NAME,
            Security.getProviders().first().name,
            "restored at slot 1, where the PGP and CMS code expects to find it",
        )
    }

    @Test
    fun `a throwing block still restores the provider`() {
        assertFailsWith<IllegalStateException> {
            BouncyCastleRegistry.demoted { error("boom") }
        }

        assertNotNull(
            Security.getProvider(BouncyCastleProvider.PROVIDER_NAME),
            "a failed keystore write must not leave the process without BouncyCastle",
        )
    }

    @Test
    fun `ensureRegistered twice does not duplicate the provider`() {
        BouncyCastleRegistry.ensureRegistered()
        BouncyCastleRegistry.ensureRegistered()

        assertEquals(
            1,
            Security.getProviders().count { it.name == BouncyCastleProvider.PROVIDER_NAME },
            "a duplicate provider is how resolution order stops being predictable",
        )
    }

    /**
     * Both nesting directions, because only one of them is a deadlock and the other is a lie.
     *
     * `demoted { withBouncyCastle {} }` would hand out a read lock while BouncyCastle is
     * deliberately absent — the caller would resolve nothing, or the wrong thing.
     * `withBouncyCastle { demoted {} }` is the actual deadlock: a `ReentrantReadWriteLock` cannot
     * upgrade, so the thread waits on a lock it holds itself, forever. Refusing names the mistake.
     */
    @Test
    fun `both nesting directions are refused rather than deadlocking`() {
        BouncyCastleRegistry.demoted {
            assertFailsWith<IllegalStateException> {
                BouncyCastleRegistry.withBouncyCastle { "unreachable" }
            }
        }

        BouncyCastleRegistry.withBouncyCastle {
            assertFailsWith<IllegalStateException> {
                BouncyCastleRegistry.demoted { "unreachable" }
            }
        }
    }

    /**
     * The inner block finishing does not mean the demotion is over. A boolean flag cleared by the
     * inner `finally` said it did, and the next `withBouncyCastle` on that thread would then be
     * allowed to run — with BouncyCastle still removed by the outer demotion.
     */
    @Test
    fun `a nested demotion does not declare the outer one finished`() {
        BouncyCastleRegistry.demoted {
            BouncyCastleRegistry.demoted { }

            assertNull(
                Security.getProvider(BouncyCastleProvider.PROVIDER_NAME),
                "the outer demotion is still in force",
            )
            assertFailsWith<IllegalStateException> {
                BouncyCastleRegistry.withBouncyCastle { "unreachable" }
            }
        }

        assertNotNull(Security.getProvider(BouncyCastleProvider.PROVIDER_NAME))
    }

    /**
     * What the whole registry is for, stated as the property the call sites actually rely on: an
     * operation handed the provider *instance* keeps working no matter what the global list is
     * doing. Every production by-name lookup was converted to this, which is why they need no lock.
     */
    @Test
    fun `a provider instance still works while bouncy castle is demoted`() {
        BouncyCastleRegistry.demoted {
            val keyStore = KeyStore.getInstance("PKCS12", BouncyCastleRegistry.provider)
            keyStore.load(null, null)

            assertEquals(
                BouncyCastleRegistry.provider,
                keyStore.provider,
                "an instance resolves nothing through the global list",
            )
        }
    }

    /**
     * The race, reproduced. One thread demotes in a loop — the keystore writers' pattern — while
     * another resolves `"BC"` by name, which is what CMS sealing, the PKCS#12 certificate helper
     * and portable-vault recovery all do. Before the registry this threw
     * `NoSuchProviderException` within a few iterations.
     */
    @Test
    fun `resolving BC by name never fails while another thread is demoting`() {
        val failure = AtomicReference<Throwable?>(null)
        val rounds = 300
        // Both threads wait on the barrier, so the two loops really do overlap rather than the
        // first finishing before the second is scheduled.
        val start = CyclicBarrier(2)

        val demoter = thread(name = "demoter") {
            start.await()
            repeat(rounds) {
                runCatching { BouncyCastleRegistry.demoted { Thread.yield() } }
                    .onFailure { failure.compareAndSet(null, it) }
            }
        }
        val resolver = thread(name = "resolver") {
            start.await()
            repeat(rounds) {
                // Every failure is recorded, not only NoSuchProviderException: a thread dying on
                // something unexpected must fail this test rather than end it quietly.
                runCatching {
                    BouncyCastleRegistry.withBouncyCastle {
                        KeyStore.getInstance("PKCS12", BouncyCastleProvider.PROVIDER_NAME)
                    }
                }.onFailure { failure.compareAndSet(null, it) }
            }
        }

        demoter.join()
        resolver.join()

        assertNull(failure.get(), "a by-name lookup raced a demotion: ${failure.get()}")
    }
}
