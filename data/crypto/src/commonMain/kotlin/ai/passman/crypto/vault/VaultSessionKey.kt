package ai.passman.crypto.vault

import ai.passman.crypto.KeyGuard

/**
 * The unwrapped Device Master Key, held for the lifetime of one login session and nothing longer.
 *
 * This lives in `commonMain` on purpose. `LocalPasswordRepository` and `LocalUserRepository` are
 * `commonMain` files in a module that compiles `iosArm64`/`iosSimulatorArm64`, so the moment a JVM
 * type appears in their declarations the iOS targets stop building. Only the *implementation* of
 * [VaultCipher] is JVM/Android; this holder and the interface are not.
 *
 * The material is deliberately opaque. There is no public accessor returning the array, no
 * `equals`/`hashCode` (identity comparison is the right one for a key handle, and a content compare
 * invites a non-constant-time one), and [toString] is redacted so that a stray log line, a crash
 * report or a debugger's default rendering of an enclosing object cannot print the key. It must never
 * be logged, serialized, placed in `AppUser`, or written to preferences.
 *
 * Wiping is best-effort in the same sense `HybridKem.wipe` documents: [destroy] zeroes the array this
 * object holds — which is the caller's array, not a copy — but any bytes the JCE has already copied
 * into its own buffers are outside this object's control.
 */
class VaultSessionKey internal constructor(private val material: ByteArray) {

    init {
        require(material.size == MATERIAL_BYTES) {
            "vault session key must be $MATERIAL_BYTES bytes, was ${material.size}"
        }
    }

    private var destroyed = false

    /**
     * Serialises the copy in [withMaterial] against the zeroing in [destroy]. See [KeyGuard] for why
     * this is a lock and not a cleverly ordered volatile flag.
     */
    private val guard = KeyGuard()

    /**
     * Run [block] against a **private copy** of the key material, wiped when it returns.
     *
     * Replaces an accessor that handed back the live array. [destroy] runs from a background
     * coroutine at an arbitrary moment — the idle lock fires it — so an operation that held the live
     * array could be zeroed mid-cipher. Worse, [destroy] used to zero *before* it set its flag, so
     * there was a window where the accessor returned 32 zero bytes and threw nothing at all: a seal
     * and its verification would both run against zeros, agree with each other, and publish a vault
     * encrypted under an all-zero key — unopenable by the real key and openable by anyone who
     * guesses the obvious. `sealAndVerify` cannot catch that, because it checks the round trip, not
     * the key.
     *
     * A copy costs 32 bytes and removes the whole class: [destroy] may zero the original at any
     * moment, and an operation already inside this function finishes against a key that is still
     * whole.
     *
     * **Never let the parameter escape the block.** It is wiped in the `finally`, so a caller that
     * returns it, stores it or closes over it past the call ends up with the 32 zero bytes described
     * above. Return *derived* material, never the DMK.
     *
     * Only the copy and the check are under [guard]; [block] is not. Holding the lock across caller
     * code would let a slow key derivation block [destroy], which is the operation-lease behaviour
     * this deliberately avoids. The consequence, stated rather than discovered: [destroy] no longer
     * bounds the DMK's lifetime — an operation that started just before logout holds a valid copy
     * for its full duration afterwards.
     */
    internal fun <T> withMaterial(block: (ByteArray) -> T): T {
        val copy = guard.withLock {
            check(!destroyed) { "vault session key has been destroyed" }
            material.copyOf()
        }
        try {
            return block(copy)
        } finally {
            copy.fill(0)
        }
    }

    /** Zero the key material. Idempotent; every later use fails loudly. */
    fun destroy() = guard.withLock {
        destroyed = true
        material.fill(0)
    }

    override fun toString(): String = "VaultSessionKey(**redacted**)"

    internal companion object {
        /** 256 bits, matching the Device Master Key the keyring wraps. */
        const val MATERIAL_BYTES = 32
    }
}
