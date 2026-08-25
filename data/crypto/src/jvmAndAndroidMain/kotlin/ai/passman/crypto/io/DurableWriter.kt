package ai.passman.crypto.io

import java.io.File
import java.io.OutputStream

/**
 * The durable-write seam. [DurableFiles] is the only production implementation and the default
 * everywhere; this exists so a test can make the write fail part-way.
 *
 * That is not a convenience. The whole point of moving the keystore and PGP writers onto
 * temp+fsync+replace is what happens when a write dies in the middle, and on the real path there is
 * no way to provoke that: `KeyStore.store` cannot be made to throw through the public API (a wrong
 * password fails at *load*, before anything is truncated), `PGPKeyRing.encode` builds entirely in
 * memory before the file is opened, and both are reached through `KeyStore.getInstance` /
 * `PgpKeys.getSecretKeyRing` calls the clients make internally. A durability test with no failure to
 * survive passes against the unfixed code and certifies nothing — which is exactly the class of bug
 * this work exists to remove, so it must not be the class of bug in its own tests.
 *
 * Same shape as `SyncPasswords`' injectable clock and `TransferViewModel`'s `teardownScope`.
 */
interface DurableWriter {
    fun write(target: File, onTempCreated: (File) -> Unit = {}, block: (OutputStream) -> Unit)
}
