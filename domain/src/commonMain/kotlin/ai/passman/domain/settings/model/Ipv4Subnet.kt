package ai.passman.domain.settings.model

/**
 * Whether [host] falls inside the network [local]/[prefixLength].
 *
 * The cheapest question peer resolution can ask: a stored peer address that is not on any network
 * this device currently holds is very unlikely to answer, so it can be tried last and given up on
 * quickly instead of being retried for the full sync budget.
 *
 * **Not a proof of unreachability, and callers must not treat it as one.** IP routes between
 * subnets; on a multi-VLAN office LAN a peer on `10.0.5.0/24` is perfectly reachable from
 * `10.0.4.0/24`. A false answer here means "demote and stop early", never "refuse to try".
 *
 * Returns false rather than throwing on anything it cannot answer — malformed input, an
 * out-of-range prefix, and in particular `prefixLength == 0`, which is k2k's "the platform did not
 * report one" sentinel. Reading 0 as `/0` would make every address on earth plausible and reading it
 * as `/24` would be a guess, so an unknown prefix narrows nothing.
 *
 * Hand-parsed rather than using `java.net`: this module compiles for JS and iOS.
 */
internal fun sameSubnet(host: String, local: String, prefixLength: Int): Boolean {
    if (prefixLength !in 1..32) return false
    val hostBits = ipv4ToInt(host) ?: return false
    val localBits = ipv4ToInt(local) ?: return false
    // `ushr` on a 32-bit prefix would be a no-op shift on the JVM (shift counts are taken mod 32),
    // leaving every bit set - which happens to be the mask /32 wants, but only by accident. Built
    // from the top instead so the intent survives a reader.
    val mask = (-1 shl (32 - prefixLength))
    return (hostBits and mask) == (localBits and mask)
}

/** A dotted quad as a big-endian 32-bit value, or null if it is not one. */
private fun ipv4ToInt(literal: String): Int? {
    val parts = literal.split('.')
    if (parts.size != 4) return null
    var value = 0
    for (part in parts) {
        // Rejects "", "+1", "1e2", " 1" and anything non-decimal; toIntOrNull alone would accept a
        // leading sign, and an octet is unsigned by definition.
        if (part.isEmpty() || part.length > 3 || !part.all { it in '0'..'9' }) return null
        // And rejects a leading zero, which is not a formatting nit: `inet_aton` and much of the
        // networking world read `010` as octal 8 while this parser would read 10. Accepting it means
        // answering "same subnet" about an address the OS would resolve somewhere else entirely.
        if (part.length > 1 && part[0] == '0') return null
        val octet = part.toIntOrNull() ?: return null
        if (octet !in 0..255) return null
        value = (value shl 8) or octet
    }
    return value
}
