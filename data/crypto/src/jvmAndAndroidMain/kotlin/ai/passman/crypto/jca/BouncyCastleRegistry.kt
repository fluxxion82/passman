package ai.passman.crypto.jca

import java.security.Provider
import java.security.Security
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.util.Properties

/**
 * The one place BouncyCastle's position in the global JCA provider list is allowed to change.
 *
 * **Why anything moves it at all.** A PKCS#12 keystore loaded by SUN resolves its PBE ciphers
 * through the provider list at *use* time. With BouncyCastle at slot 1 BC's PBE wins, the key bag
 * is written in BC's format, and SUN cannot read it back — `getKey` fails with "Given final block
 * not properly padded". So the keystore writers take BC *out* of the list for the duration of a
 * SUN-flavoured operation and put it back afterwards.
 *
 * **Why that needed a lock.** The list is process-global and three places were mutating it with no
 * coordination — two keystore writers and the PGP decrypt path — while CMS sealing, the PKCS#12
 * certificate helper and the portable-vault recovery all resolve the provider *by name*. A login
 * probe demoting BC on one thread while a vault save resolved `"BC"` on another produced
 * `NoSuchProviderException`; BC reinserted in the middle of a SUN `getKey` produced a padding
 * failure that surfaces to the user as a wrong password. Both are concurrent pairs this app really
 * has: sync runs on its own scope while the UI keeps working.
 *
 * **The rule: [demoted] is outermost.** It takes the write lock, so nothing may resolve `"BC"` by
 * name while it runs, and calling it from inside [withBouncyCastle] is a programming error rather
 * than a deadlock — `ReentrantReadWriteLock` cannot upgrade a read lock, so it would block forever.
 * That case is detected and refused with a message naming the mistake.
 *
 * Where an API accepts a [Provider] *instance*, pass one and take no lock at all — that is what the
 * PGP code does with its own `BouncyCastleProvider`, and it is strictly better than either mode
 * here. This class is for the calls that can only name a provider.
 */
object BouncyCastleRegistry {

    init {
        // BC 1.87 halved the default for PKCS#12 store(). Keep the previous work factor
        // for new writes, including stores created with the explicit provider instance.
        // BC ignores values above 2,500,000. Leave stronger valid operator settings intact.
        val property = Properties.PKCS12_STORE_IT_COUNT
        val configured = Properties.getPropertyValue(property)?.toIntOrNull()
        if (configured == null || configured !in 600_000..2_500_000) {
            Security.setProperty(property, "600000")
        }
    }

    private val lock = ReentrantReadWriteLock()

    /**
     * How deep this thread is inside [demoted]. A depth, not a flag: [demoted] is reentrant because
     * the write lock is, and a boolean cleared by the inner `finally` would declare the demotion
     * over while the outer one was still running.
     */
    private val demotionDepth = ThreadLocal.withInitial { 0 }

    /**
     * The provider instance to hand to any JCA builder that will take one.
     *
     * **Prefer this to every form of by-name lookup.** A builder given the instance resolves nothing
     * through the global list, so it cannot be affected by a demotion and needs no lock at all —
     * which is why the CMS, PKCS#12, recovery and PGP paths pass it rather than the string "BC".
     * It is a different object from the one [ensureRegistered] installs, and that is fine: JCA does
     * not require a passed provider to be registered.
     */
    val provider: Provider by lazy { BouncyCastleProvider() }

    /**
     * Register BouncyCastle (and the PQC provider) once, replacing whatever "BC" the platform
     * shipped.
     *
     * Android bundles an old, cut-down BouncyCastle under the same name, so the bundled one has to
     * be removed rather than merely outranked. Idempotent and cheap after the first call.
     */
    fun ensureRegistered() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) is BouncyCastleProvider &&
            Security.getProvider(PQC_PROVIDER_NAME) != null
        ) {
            return
        }
        lock.write {
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) !is BouncyCastleProvider) {
                Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
                Security.insertProviderAt(BouncyCastleProvider(), 1)
            }
            if (Security.getProvider(PQC_PROVIDER_NAME) == null) {
                Security.addProvider(BouncyCastlePQCProvider())
            }
        }
    }

    /**
     * Run [block] with BouncyCastle **out** of the provider list, restoring it afterwards.
     *
     * Exclusive: no other thread may be resolving a provider by name for the duration. Restoration
     * happens in a `finally`, so a throwing block cannot leave the process without BC.
     */
    fun <T> demoted(block: () -> T): T {
        // A read lock cannot be upgraded, so taking the write lock while holding it blocks this
        // thread against itself, forever. Refusing says which call is the mistake; deadlocking says
        // nothing at all.
        check(lock.readHoldCount == 0) {
            "demoted inside withBouncyCastle: a read lock cannot be upgraded to a write lock. " +
                "Take BouncyCastleRegistry.provider explicitly in the outer block instead."
        }
        return lock.write {
            val present = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) != null
            if (present) Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            demotionDepth.set(demotionDepth.get() + 1)
            try {
                block()
            } finally {
                demotionDepth.set(demotionDepth.get() - 1)
                if (present && Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                    Security.insertProviderAt(BouncyCastleProvider(), 1)
                }
            }
        }
    }

    /**
     * Run [block] with BouncyCastle guaranteed present and no demotion able to run underneath it.
     *
     * Shared: any number of threads may hold this at once. Wrap every `getInstance(…, "BC")` that
     * cannot take a [Provider] instance instead.
     */
    fun <T> withBouncyCastle(block: () -> T): T {
        check(demotionDepth.get() == 0) {
            "withBouncyCastle inside demoted: BouncyCastle is deliberately absent here, and a read " +
                "lock cannot be taken while this thread holds the write lock. Take the provider " +
                "instance explicitly instead of resolving \"BC\" by name."
        }
        ensureRegistered()
        return lock.read { block() }
    }

    private const val PQC_PROVIDER_NAME = "BCPQC"
}
