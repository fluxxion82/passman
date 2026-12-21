package ai.passman.pgp.utils

import java.io.ByteArrayOutputStream
import kotlin.coroutines.cancellation.CancellationException
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPKeyRing
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory

/** The refusal for a key edit that cannot account for every byte of the key files it would rewrite. */
internal const val UNSAFE_KEY_EDIT = "Cannot edit this key safely. The key files were left unchanged."

/**
 * One ring of a key file, found by its primary fingerprint, that can be swapped for an edited copy
 * while every other byte of the file stays as it was.
 *
 * A key file can hold several rings, and rewriting it from the one ring that was edited loses the
 * rest. Here only the selected ring's bytes are replaced; the rest are copied verbatim, armor
 * headers and line endings included (see [KeyArmor]). Anything this cannot account for refuses
 * before an output exists: a second armored block, bytes that are not packets, a packet ahead of
 * the first key, a ring Bouncy Castle parses differently from the packets on disk, or a packet in
 * the selected ring that Bouncy Castle would not write back.
 */
internal class KeyRingSlot<R : PGPKeyRing> private constructor(
    private val armor: KeyArmor?,
    private val packets: ByteArray,
    private val ranges: List<IntRange>,
    private val index: Int,
    val ring: R,
) {
    /** The whole file, in its original encoding, with [updated] in place of [ring]. */
    fun replacedWith(updated: R, removedFingerprint: ByteArray? = null): ByteArray = guarded {
        require(updated.publicKey.hasFingerprint(ring.publicKey.fingerprint))
        val range = ranges[index]
        val encoded = updated.encoded
        val output = ByteArrayOutputStream()
        output.write(packets, 0, range.first)
        output.write(encoded)
        output.write(packets, range.last + 1, packets.size - range.last - 1)
        val result = output.toByteArray()

        // Read back what would be written: the same rings, with the edit where it was meant to go.
        val rings = parseRings(result)
        require(rings.size == ranges.size && rings[index].encoded.contentEquals(encoded))
        // publicKeys includes the public-only subkeys of a secret ring.
        val retained = rings[index].publicKeys.asSequence().map { it.fingerprint.toHexString() }.toSet()
        for (key in ring.publicKeys) {
            val removed = removedFingerprint != null && key.hasFingerprint(removedFingerprint)
            require((key.fingerprint.toHexString() in retained) == !removed)
        }
        if (armor == null) result else armor.encode(result).also { require(KeyArmor(it).decode().contentEquals(result)) }
    }

    companion object {
        /**
         * The ring of [type] whose primary fingerprint is [fingerprint]. An empty fingerprint is
         * accepted only for a file holding a single ring; it is never inferred in a collection.
         */
        fun <R : PGPKeyRing> locate(original: ByteArray, fingerprint: String, type: Class<R>): KeyRingSlot<R> = guarded {
            val armor = if (original.first() < 0) null else KeyArmor(original)
            val packets = armor?.decode() ?: original
            val rings = parseRings(packets)
            val ranges = keyRingRanges(packets)
            require(rings.size == ranges.size)
            // Bouncy Castle can skip packets. Each range must hold exactly the ring parsed in its place.
            for ((ring, range) in rings.zip(ranges)) {
                val alone = parseRings(packets.copyOfRange(range.first, range.last + 1)).single()
                require(alone.javaClass == ring.javaClass && alone.publicKey.hasFingerprint(ring.publicKey.fingerprint))
            }
            val index = if (fingerprint.isEmpty()) {
                rings.indices.single()
            } else {
                rings.indices.single { i ->
                    type.isInstance(rings[i]) &&
                        rings[i].publicKey.fingerprint.toHexString().equals(fingerprint, ignoreCase = true)
                }
            }
            val ring = type.cast(rings[index])
            // Every packet of the selected ring has to survive the rewrite.
            require(samePackets(packets.copyOfRange(ranges[index].first, ranges[index].last + 1), ring.encoded))
            KeyRingSlot(armor, packets, ranges, index, ring)
        }
    }
}

private fun parseRings(packets: ByteArray): List<PGPKeyRing> =
    JcaPGPObjectFactory(packets).asSequence().map { it as? PGPKeyRing ?: throw PGPException("not a key ring") }.toList()

private inline fun <T> guarded(block: () -> T): T =
    try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        throw PGPException(UNSAFE_KEY_EDIT)
    }
