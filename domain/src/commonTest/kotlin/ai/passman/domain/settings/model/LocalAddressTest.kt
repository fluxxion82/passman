package ai.passman.domain.settings.model

import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The label is the whole point of carrying the interface name up here.
 *
 * `192.168.4.22` alone is what the pairing screen used to show, and on a machine with Docker, a VPN
 * and a real LAN it is three plausible-looking addresses of which two silently never connect. The
 * interface name is the one label available on every platform that tells the user which is which.
 */
class LocalAddressTest {

    @Test
    fun `an address is labelled with the interface it belongs to`() {
        val address = LocalAddress(
            address = "192.168.4.22",
            interfaceName = "en0",
            siteLocal = true,
            onDefaultRoute = true,
        )

        assertEquals("192.168.4.22 (en0)", address.label)
    }

    @Test
    fun `an address with no interface name is labelled with just the address`() {
        val address = LocalAddress(
            address = "10.0.0.4",
            interfaceName = "",
            siteLocal = true,
            onDefaultRoute = false,
        )

        assertEquals("10.0.0.4", address.label)
    }
}
