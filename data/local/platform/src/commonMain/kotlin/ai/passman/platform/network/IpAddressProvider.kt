package ai.passman.platform.network

import ai.passman.domain.settings.model.LocalAddress

interface IpAddressProvider {
    /** The single address this device advertises: the head of [getLocalAddressCandidates]. */
    suspend fun getLocalIpAddress(): String

    /**
     * Every address a peer might reach this device on, best guess first, each labelled with its
     * interface. Empty when the host has no usable IPv4 address at all.
     */
    suspend fun getLocalAddressCandidates(): List<LocalAddress>
}
