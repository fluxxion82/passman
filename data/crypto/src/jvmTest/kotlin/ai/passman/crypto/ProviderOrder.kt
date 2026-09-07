package ai.passman.crypto

import java.security.Provider
import java.security.Security
import kotlin.test.assertEquals
import org.bouncycastle.jce.provider.BouncyCastleProvider

/**
 * Production's JCA order — BouncyCastle at slot 1 — established for one test and handed back
 * afterwards exactly as it was found.
 *
 * `BouncyCastleRegistry.ensureRegistered()` does neither half. It returns as soon as *a*
 * `BouncyCastleProvider` exists at *any* slot, so in a JVM where something appended one it leaves
 * the order alone — and `Security.addProvider` appends, which is what `JvmPortableVaultRecoveryTest`
 * and `PgpTest` do. "Pinned" would then mean BouncyCastle **last**, which is not an order any test
 * here means to assert against. It also installs BouncyCastle permanently, so every later class in
 * the same JVM inherits an order it never asked for: the same test-order dependence these fixtures
 * exist to remove, pointed the other way.
 *
 * Restoring by name is not enough either, because the position is the whole subject. The saved list
 * is replayed in order instead — `addProvider` appends, so re-adding the snapshot rebuilds it
 * exactly, including a JVM that had no BouncyCastle at all.
 */
internal object ProviderOrder {

    private var saved: List<Provider>? = null

    /** Fails the test rather than the assertion under it if slot 1 is not what it is asked for. */
    fun pinBouncyCastleFirst() {
        check(saved == null) { "the provider list is already pinned; restore() before pinning again" }
        saved = Security.getProviders().toList()
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        Security.insertProviderAt(BouncyCastleProvider(), 1)
        assertEquals(
            BouncyCastleProvider.PROVIDER_NAME,
            Security.getProviders().first().name,
            "slot 1 is where production installs BouncyCastle, and the position under test",
        )
    }

    fun restore() {
        val previous = saved ?: return
        saved = null
        Security.getProviders().forEach { Security.removeProvider(it.name) }
        previous.forEach { Security.addProvider(it) }
    }
}
