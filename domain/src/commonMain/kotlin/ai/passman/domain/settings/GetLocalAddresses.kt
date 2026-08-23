package ai.passman.domain.settings

import ai.passman.domain.base.Usecase
import ai.passman.domain.settings.model.LocalAddress
import ai.passman.domain.settings.repository.TransferRepository

/**
 * Every address a peer might reach this device on, best guess first.
 *
 * The companion to [GetIpAddress], not a replacement for it: that one still answers with the single
 * address this device advertises by default, and this one is what lets a screen show the user the
 * alternatives that guess is chosen from. Empty when the host has no usable IPv4 address at all.
 */
class GetLocalAddresses(
    private val transferRepository: TransferRepository,
): Usecase<Unit, List<LocalAddress>> {
    override suspend fun invoke(param: Unit): List<LocalAddress> = transferRepository.getLocalAddresses()
}
