package ai.passman.domain.settings.model

/**
 * One address a peer might reach this device on.
 *
 * The transport ranks these and picks a head; this type is what lets a screen show the *rest*. A
 * wrong pick is not a security failure — mTLS pinning and the QR digest commitment still gate
 * everything — but it fails silently: a plausible address on screen and a peer that never connects.
 * On a developer machine with Docker's `172.17/16`, a VPN tunnel and a real LAN, three addresses look
 * equally plausible and two of them are dead ends.
 *
 * @property address Dotted-quad IPv4 literal.
 * @property interfaceName The OS interface name (`en0`, `wlan0`, `docker0`, `utun4`). The only label
 *   available on every platform; what it means is for the reader to judge.
 * @property siteLocal Whether [address] is RFC 1918 (10/8, 172.16/12, 192.168/16).
 * @property onDefaultRoute Whether the OS would source off-link traffic from this address. A fact
 *   about routing rather than a recommendation — with a full-tunnel VPN up the tunnel carries the
 *   default route, which is exactly the case where the ranked pick is wrong for a LAN peer.
 * @property prefixLength How wide this address's network is, or **0 when the platform did not say**
 *   (iOS reports no netmask). Used to ask whether a stored peer address is on a network this device
 *   currently holds. Zero means *do not narrow* — never substitute a guess, because /24 assumed on a
 *   /16 network reports an on-link peer as unreachable. Defaulted so the many construction sites
 *   that do not care keep compiling, and because "unknown" is the honest value for them.
 */
data class LocalAddress(
    val address: String,
    val interfaceName: String,
    val siteLocal: Boolean,
    val onDefaultRoute: Boolean,
    val prefixLength: Int = 0,
) {
    /** `192.168.4.22 (en0)` — what a pairing screen puts on the row. */
    val label: String get() = if (interfaceName.isBlank()) address else "$address ($interfaceName)"
}
