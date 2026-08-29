package ai.passman.domain.settings.model

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The cheapest question in peer resolution: is a stored address on a network this device is
 * currently attached to? Pure arithmetic, and the reason the prefix length had to be carried up from
 * k2k rather than assumed.
 */
class Ipv4SubnetTest {

    @Test
    fun aSlash24MatchesOnlyItsOwnThirdOctet() {
        assertTrue(sameSubnet("192.168.1.42", "192.168.1.7", 24))
        assertFalse(sameSubnet("192.168.2.42", "192.168.1.7", 24))
    }

    /**
     * The case a /24 assumption gets wrong and the whole reason task 1 exists: on a /16 corporate
     * LAN these two are on-link and a guessed /24 would call the peer unreachable.
     */
    @Test
    fun aSlash16MatchesAcrossTheThirdOctet() {
        assertTrue(sameSubnet("10.4.1.9", "10.4.200.1", 16))
        assertFalse(sameSubnet("10.5.1.9", "10.4.200.1", 16))
    }

    @Test
    fun aSlash25SplitsTheFinalOctetInHalf() {
        assertTrue(sameSubnet("192.168.1.100", "192.168.1.127", 25))
        assertFalse(sameSubnet("192.168.1.128", "192.168.1.127", 25))
    }

    @Test
    fun aSlash32MatchesOnlyItself() {
        assertTrue(sameSubnet("192.168.1.7", "192.168.1.7", 32))
        assertFalse(sameSubnet("192.168.1.8", "192.168.1.7", 32))
    }

    @Test
    fun theNarrowAndWideEdgesBehave() {
        assertTrue(sameSubnet("10.0.0.1", "10.0.0.0", 31))
        assertFalse(sameSubnet("10.0.0.2", "10.0.0.0", 31))
        assertTrue(sameSubnet("10.0.0.1", "127.255.255.255", 1))
        assertFalse(sameSubnet("200.0.0.1", "127.255.255.255", 1))
    }

    /**
     * Zero is k2k's "the platform did not tell me" sentinel. Treating it as /0 would make every
     * address on earth plausible; treating it as /24 would be a guess. It matches nothing, so a
     * caller that cannot narrow simply does not narrow.
     */
    @Test
    fun anUnknownPrefixMatchesNothing() {
        assertFalse(sameSubnet("192.168.1.42", "192.168.1.7", 0))
    }

    @Test
    fun anOutOfRangePrefixMatchesNothing() {
        assertFalse(sameSubnet("192.168.1.42", "192.168.1.7", 33))
        assertFalse(sameSubnet("192.168.1.42", "192.168.1.7", -1))
    }

    /** Malformed input is an answer of "no" rather than a crash on a screen. */
    @Test
    fun malformedInputIsRefusedRatherThanThrown() {
        assertFalse(sameSubnet("not-an-address", "192.168.1.7", 24))
        assertFalse(sameSubnet("192.168.1.42", "", 24))
        assertFalse(sameSubnet("192.168.1", "192.168.1.7", 24))
        assertFalse(sameSubnet("192.168.1.256", "192.168.1.7", 24))
        assertFalse(sameSubnet("192.168.1.1.1", "192.168.1.7", 24))
    }

    /**
     * A leading zero is not a formatting nit. `inet_aton` and much of the networking world read
     * `010` as octal 8 while a plain decimal parse reads 10, so accepting it means answering "same
     * subnet" about an address the OS would resolve somewhere else.
     */
    @Test
    fun aLeadingZeroOctetIsRefused() {
        assertFalse(sameSubnet("010.4.1.9", "10.4.1.9", 24))
        assertFalse(sameSubnet("001.002.003.004", "1.2.3.4", 24))
        // A bare zero octet is still perfectly ordinary.
        assertTrue(sameSubnet("10.0.0.5", "10.0.0.7", 24))
    }
}
