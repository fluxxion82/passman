package ai.passman.domain.connectivity.model

/**
 * The number two people compare by eye to check that each device holds the other's real identity.
 *
 * It is one 30-digit half per device, not one digest over both. A half is fixed by its own device's
 * identity alone, so nothing the other end of the connection supplies can alter it. A single digest
 * over both identities lacks that property, which is why the 25-digit v1 format is gone and must not
 * come back, not even for older peers.
 *
 * It hashes the identity digest rather than the bundle because [TrustedDevice.identityDigest] is
 * stored: the number of a saved pairing can be recomputed without contacting the peer.
 *
 * The format is frozen. Both devices have to compute it identically.
 */
object SafetyNumber {
    /** Lines the number is shown in, three groups each. */
    const val ROWS = 4

    private const val DIGEST_BYTES = 32
    private const val GROUPS_PER_HALF = 6
    private const val GROUPS_PER_ROW = 3
    private const val BYTES_PER_GROUP = 5
    private val HALF_DOMAIN = "passman-device-safety-half-v2".encodeToByteArray()

    /** [first] and [second] are identity digests. [hash] computes SHA-256. */
    fun between(first: ByteArray, second: ByteArray, hash: (ByteArray) -> ByteArray): String {
        require(first.size == DIGEST_BYTES && second.size == DIGEST_BYTES) {
            "Both identity digests must be $DIGEST_BYTES bytes"
        }
        return listOf(half(first, hash), half(second, hash)).sorted().joinToString(" ")
    }

    fun rows(number: String): List<String> =
        number.split(' ').chunked(GROUPS_PER_ROW).map { it.joinToString(" ") }

    private fun half(digest: ByteArray, hash: (ByteArray) -> ByteArray): String {
        val bytes = hash(HALF_DOMAIN + digest)
        return (0 until GROUPS_PER_HALF).joinToString(" ") { group ->
            val offset = group * BYTES_PER_GROUP
            var value = 0L
            for (index in offset until offset + BYTES_PER_GROUP) {
                value = (value shl 8) or (bytes[index].toLong() and 0xFFL)
            }
            (value % 100_000).toString().padStart(5, '0')
        }
    }
}
