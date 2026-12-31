package ai.passman.platform.repository

import ai.passman.crypto.EnvelopeCodec
import ai.passman.platform.transfer.StoredPeerKeys
import ai.passman.repo.crypto.HybridKeyManager
import ai.passman.repo.crypto.MlDsaKeyManager
import ai.passman.repo.tls.SyncTlsProvider
import ai.passman.domain.connectivity.model.PairingSecurity
import ai.passman.domain.connectivity.model.TrustedDevice

/**
 * The per-pairing-policy crypto of the receive server: which paired device an authenticated inbound
 * call belongs to, what that device's pairing permits on the wire, and how a sync-pull response is
 * sealed back to it.
 *
 * Split out of [FileTransferRepository], which keeps the server lifecycle and the handler wiring.
 */
internal class InboundSyncPolicy(
    private val syncTlsProvider: SyncTlsProvider,
    private val hybridKeyManager: HybridKeyManager,
    private val mlDsaKeyManager: MlDsaKeyManager,
) {

    /**
     * The paired device behind an authenticated inbound call, or a loud failure. Fails closed on a
     * null pin (plaintext or unverified — the mTLS data server always has a pin, so this is a
     * misconfiguration, not a legacy case) and on a pin no paired device matches (e.g. the device
     * was removed after its TLS handshake). A pin shared by several pairings in an older store
     * is also refused.
     */
    suspend fun trustedSender(pin: String?): TrustedDevice {
        val matches = syncTlsProvider.devicesForPin(pin)
        return when (matches.size) {
            1 -> matches.single()
            0 -> error("inbound sync rejected: caller pin '${pin ?: "<none>"}' does not match a paired device")
            // A separate message because the remedy is different: not "pair this device" but
            // "remove the duplicate pairing". Resolving to one of them would pick the decryption
            // policy by accident, which is how an unsigned payload gets accepted for a pairing that
            // requires a signed hybrid envelope.
            else -> error(
                "inbound sync rejected: caller pin matches ${matches.size} pairings " +
                    "(${matches.joinToString { it.name }}); their policies may differ, so none is applied",
            )
        }
    }

    /**
     * Decrypt an inbound payload under [sender]'s pairing policy — exhaustive, so a new
     * [PairingSecurity] value fails compilation rather than inheriting either branch:
     *
     * - `LegacyRsa`: unsigned suite 3 or suite 4 verified against its embedded key.
     * - `AwaitingConfirmation`: refused. The stored PQ keys exist but are not currently verified,
     *   and processing the payload as legacy instead would be a silent downgrade.
     * - `SignedHybridRequired`: only a suite-4 envelope signed by the ML-DSA key persisted at
     *   pairing. Everything else — unsigned v3, valid v4 under a different key, a substituted
     *   embedded key — throws here, before anything is staged or written.
     */
    suspend fun decryptInbound(sender: TrustedDevice, fileBytes: ByteArray): ByteArray =
        when (sender.pairingSecurity) {
            PairingSecurity.LegacyRsa -> {
                require(EnvelopeCodec.hasHybridHeader(fileBytes)) { "not a hybrid envelope" }
                val hybridPrivate = hybridKeyManager.getKeyPair()?.privateKey
                    ?: error("hybrid (v3) envelope but no hybrid private key")
                EnvelopeCodec.decrypt(fileBytes, hybridPrivate)
            }

            PairingSecurity.AwaitingConfirmation ->
                error(StoredPeerKeys.reverificationRefusal(sender.name))

            PairingSecurity.SignedHybridRequired -> {
                val expectedSenderKey = StoredPeerKeys.mldsaVerifyKey(sender)
                    ?: error("no stored ML-DSA key for '${sender.name}'; refusing signed hybrid payload")
                require(EnvelopeCodec.hasHybridHeader(fileBytes, requireSignature = true)) {
                    "signed hybrid (v4) envelope required"
                }
                val hybridPrivate = hybridKeyManager.getKeyPair()?.privateKey
                    ?: error("hybrid private key unavailable; cannot accept signed hybrid payload")
                EnvelopeCodec.decryptSignedHybrid(fileBytes, hybridPrivate, expectedSenderKey)
            }
        }

    /**
     * Seal a sync-pull response for [caller] — the outbound half of the receive server, under the
     * same exhaustive dispatch. For a `SignedHybridRequired` caller the response is encrypted to the
     * hybrid key persisted at pairing, never to [wireClientKey]: the wire key arrives with no more
     * authenticity than the transport, and honouring it would let anything that subverts the
     * transport redirect the vault to its own key. Legacy callers keep today's wire-key behaviour.
     */
    suspend fun sealSyncPullResponse(
        caller: TrustedDevice,
        plain: ByteArray,
        wireClientKey: ByteArray,
    ): ByteArray = when (caller.pairingSecurity) {
        PairingSecurity.LegacyRsa -> EnvelopeCodec.encryptHybrid(
            plain,
            EnvelopeCodec.deserializePublicKey(wireClientKey),
            mlDsaKeyManager.getKeyPair(),
        )

        PairingSecurity.AwaitingConfirmation ->
            error(StoredPeerKeys.reverificationRefusal(caller.name))

        PairingSecurity.SignedHybridRequired -> {
            val recipient = StoredPeerKeys.hybridRecipient(caller)
                ?: error("no stored hybrid key for '${caller.name}'; refusing sync pull")
            val signer = mlDsaKeyManager.getKeyPair()
                ?: error("local ML-DSA signing key unavailable; refusing sync pull")
            EnvelopeCodec.encryptHybrid(plain, recipient, signer)
        }
    }
}
