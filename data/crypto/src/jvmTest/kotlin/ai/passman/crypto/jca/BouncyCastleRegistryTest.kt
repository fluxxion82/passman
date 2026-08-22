package ai.passman.crypto.jca

import java.security.KeyStore
import java.security.NoSuchProviderException
import java.security.Security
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
     * The mistake the ordering rule exists to catch. A read lock cannot be upgraded, so without the
     * check this deadlocks on itself rather than reporting anything.
     */
    @Test
    fun `demoting inside a bouncy castle block is refused rather than deadlocking`() {
        BouncyCastleRegistry.demoted {
            assertFailsWith<IllegalStateException> {
                BouncyCastleRegistry.withBouncyCastle { "unreachable" }
            }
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

        val demoter = thread(name = "demoter") {
            repeat(rounds) {
                runCatching { BouncyCastleRegistry.demoted { Thread.yield() } }
                    .onFailure { failure.compareAndSet(null, it) }
            }
        }
        val resolver = thread(name = "resolver") {
            repeat(rounds) {
                try {
                    BouncyCastleRegistry.withBouncyCastle {
                        KeyStore.getInstance("PKCS12", BouncyCastleProvider.PROVIDER_NAME)
                    }
                } catch (error: NoSuchProviderException) {
                    failure.compareAndSet(null, error)
                }
            }
        }

        demoter.join()
        resolver.join()

        assertNull(failure.get(), "a by-name lookup raced a demotion: ${failure.get()}")
    }
}
