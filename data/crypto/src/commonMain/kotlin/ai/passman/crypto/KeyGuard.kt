package ai.passman.crypto

/**
 * Mutual exclusion around key material that a background thread may destroy mid-use.
 *
 * Deliberately its own tiny abstraction rather than a dependency. `kotlinx.atomicfu` is the
 * conventional multiplatform answer, but it is not on this project's classpath and its *locks* API
 * is experimental — a new experimental dependency inside the class that holds the Device Master Key
 * is a poor trade for two functions.
 *
 * **Not a substitute for `@Volatile` on a flag — a replacement for the whole idea of hand-ordering
 * one.** An earlier design guarded [ai.passman.crypto.vault.VaultSessionKey] with a volatile
 * `destroyed` flag, copying before checking it in the reader and setting it before zeroing in the
 * writer, on the theory that every interleaving was then either correct or a loud throw. That is
 * true only under sequential consistency. A volatile store is a *release*, so plain stores after it
 * (the zeroing) may be reordered ahead of it; a volatile load is an *acquire*, so plain loads before
 * it (the copy) may sink after it. Either reordering alone yields a reader that copies zeroes and
 * then reads the flag as false — an all-zero key used as if it were real. x86 will not do it, which
 * is exactly why it would have survived desktop testing; every Android device and every
 * Apple-silicon Mac is ARM, where both reorderings are permitted outright.
 */
internal expect class KeyGuard() {
    fun <T> withLock(block: () -> T): T
}
