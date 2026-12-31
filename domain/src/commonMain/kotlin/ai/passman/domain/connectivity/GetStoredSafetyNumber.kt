package ai.passman.domain.connectivity

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.DeviceIdentityBundle
import ai.passman.domain.connectivity.model.PairingSecurity
import ai.passman.domain.connectivity.model.SafetyNumber
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.service.FingerprintService
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Recompute a saved pairing's safety number locally. Null lets callers omit the number when the
 * pairing or identities cannot supply one. If the numbers differ, pair again. Regenerating a key
 * also changes the number.
 */
@OptIn(ExperimentalEncodingApi::class)
class GetStoredSafetyNumber(
    private val fingerprintService: FingerprintService,
) : Usecase<TrustedDevice, String?> {
    override suspend fun invoke(param: TrustedDevice): String? {
        if (param.pairingSecurity != PairingSecurity.SignedHybridRequired) return null
        val peerDigest = param.identityDigest?.decodeDigest() ?: return null
        if (!param.hasUsablePeerKeys()) return null
        val own = when (val result = fingerprintService.getOwnDeviceIdentityBundle()) {
            is Outcome.Success -> result.value
            is Outcome.Error -> return null
        }
        return SafetyNumber.between(own.digest(fingerprintService), peerDigest, fingerprintService::digest)
    }

    private fun TrustedDevice.hasUsablePeerKeys(): Boolean {
        val hybridKey = hybridPublicKey ?: return false
        val signingKey = mldsaPublicKey ?: return false
        return try {
            DeviceIdentityBundle.validateKeyLengths(Base64.Default.decode(hybridKey), Base64.Default.decode(signingKey))
            true
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    private fun String.decodeDigest(): ByteArray? {
        val format = when (length) {
            DIGEST_HEX_LENGTH -> HexFormat.Default
            COLON_DIGEST_HEX_LENGTH -> COLON_HEX_FORMAT
            else -> return null
        }
        return try {
            hexToByteArray(format)
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private companion object {
        const val DIGEST_BYTES = 32
        const val DIGEST_HEX_LENGTH = DIGEST_BYTES * 2
        const val COLON_DIGEST_HEX_LENGTH = DIGEST_HEX_LENGTH + DIGEST_BYTES - 1
        val COLON_HEX_FORMAT = HexFormat { bytes.byteSeparator = ":" }
    }
}
