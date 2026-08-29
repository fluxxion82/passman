package ai.passman.platform.network

import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.settings.model.LocalAddress
import com.k2k.NetInterface
import kotlinx.coroutines.withContext

/**
 * "Reach me here" for pairing and for the address shown on Transfer and Trusted Devices — k2k's
 * answer, on desktop and Android alike.
 *
 * **Android used to answer this itself, with `WifiManager.connectionInfo.ipAddress`.** That was not
 * better logic, it was a narrower question that happened to coincide with the right answer on a
 * phone: `connectionInfo` is deprecated since API 31, is Wi-Fi-only, and returns `0.0.0.0` on
 * Ethernet, USB tether and a cellular hotspot. It survived only because k2k's selection could not
 * be trusted on a handset — it took the first enumerated address, which on a Pixel 8 is the 464XLAT
 * CLAT address on the cellular interface while `wlan0` holds the LAN one.
 *
 * k2k now ranks candidates rather than guessing: site-local on the default route first, then the
 * other site-local addresses, then the rest, with loopback and link-local excluded outright. That
 * covers the handset case *and* the desktop one this app actually ships into — `isSiteLocalAddress`
 * is true for Docker's `172.17/16`, VirtualBox's `192.168.56/24` and most VPN tunnels, so
 * first-enumerated-wins was a coin flip on any developer machine. One implementation, tested once,
 * in the library that owns the transport.
 *
 * The default-route probe behind that ranking opens a `DatagramSocket` to a TEST-NET-1 address and
 * sends nothing, so it needs `INTERNET` (which the app already holds for sync) and reaches no
 * network.
 *
 * A wrong answer here is not a security hole — mTLS pinning and the QR digest commitment still gate
 * everything — but it fails *silently*: a plausible address on screen and a sync that never happens.
 * So the ranked head is offered as the *default*, not as the only answer:
 * [getLocalAddressCandidates] hands the screen the whole ranked list, labelled, and the pairing
 * surfaces let the user take a different one. The default pick is unchanged by that — it is still
 * exactly `NetInterface.getLocalAddress()`, which is why the two are separate calls rather than this
 * one deriving the default from the list. `getLocalAddress()` has a last-resort platform answer for
 * a host whose candidate list comes back empty, and deriving would throw it away.
 */
class K2kIpAddressProvider(
    private val coroutinesContextFacade: CoroutinesContextFacade,
) : IpAddressProvider {
    override suspend fun getLocalIpAddress(): String = withContext(coroutinesContextFacade.io) {
        NetInterface.getLocalAddress()
    }

    override suspend fun getLocalAddressCandidates(): List<LocalAddress> =
        withContext(coroutinesContextFacade.io) {
            NetInterface.getLocalAddressCandidates().map {
                LocalAddress(
                    address = it.address,
                    interfaceName = it.interfaceName,
                    siteLocal = it.siteLocal,
                    onDefaultRoute = it.onDefaultRoute,
                    prefixLength = it.prefixLength,
                )
            }
        }
}
