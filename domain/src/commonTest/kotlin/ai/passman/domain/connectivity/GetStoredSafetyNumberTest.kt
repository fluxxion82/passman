package ai.passman.domain.connectivity

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.DeviceIdentityBundle
import ai.passman.domain.connectivity.model.PairingSecurity
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.service.FingerprintService
import ai.passman.domain.settings.exception.TransferFailure
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalEncodingApi::class)
class GetStoredSafetyNumberTest {
    private val own = pairingBundle(0x11)
    private val peer = pairingBundle(0x22)
    private val fingerprintService = FakePairingFingerprints(own, peer)
    private val getStoredSafetyNumber = GetStoredSafetyNumber(fingerprintService)
    private val device = storedDevice(peer, fingerprintService)

    @Test
    fun `saved pairing displays the same number as the live ceremony`() = runTest {
        val beginPairing = BeginDevicePairing(fingerprintService, PendingPairingState(), FakePairingUser())
        val pending = assertIs<Outcome.Success<PendingPairing>>(
            beginPairing(BeginDevicePairing.Parameters(host = PAIRING_PEER_HOST)),
        ).value

        assertEquals(pending.safetyNumber, getStoredSafetyNumber(device))
    }

    @Test
    fun `both devices compute the same number from their saved pairings`() = runTest {
        val peerFingerprints = FakePairingFingerprints(own = peer, peer = own)
        val number = assertNotNull(getStoredSafetyNumber(device))

        assertEquals(number, GetStoredSafetyNumber(peerFingerprints)(storedDevice(own, peerFingerprints)))
    }

    @Test
    fun `accepts either hex case with or without colons`() = runTest {
        val digest = assertNotNull(device.identityDigest)
        val number = assertNotNull(getStoredSafetyNumber(device))

        for (variant in listOf(digest.lowercase(), digest.replace(":", ""), digest.lowercase().replace(":", ""))) {
            assertEquals(number, getStoredSafetyNumber(device.copy(identityDigest = variant)), variant)
        }
    }

    @Test
    fun `returns null when the stored digest is missing or invalid`() = runTest {
        val digest = assertNotNull(device.identityDigest).replace(":", "")
        val invalidDigests = listOf(null, "", "  ", digest.dropLast(1), digest + "00", "G" + digest.drop(1), ":$digest")

        for (invalid in invalidDigests) {
            assertNull(getStoredSafetyNumber(device.copy(identityDigest = invalid)), "digest: $invalid")
        }
    }

    @Test
    fun `returns null when the stored hybrid key is missing or unusable`() = runTest {
        for (key in listOf(null, "", "  ", "!", "AQ==")) {
            assertNull(getStoredSafetyNumber(device.copy(hybridPublicKey = key)))
        }
    }

    @Test
    fun `returns null when the stored ML-DSA key is missing or unusable`() = runTest {
        for (key in listOf(null, "", "  ", "!", "AQ==")) {
            assertNull(getStoredSafetyNumber(device.copy(mldsaPublicKey = key)))
        }
    }

    @Test
    fun `returns null for a legacy pairing`() = runTest {
        assertNull(getStoredSafetyNumber(device.copy(pairingSecurity = PairingSecurity.LegacyRsa)))
    }

    @Test
    fun `returns null for a pairing awaiting confirmation after local keys were replaced`() = runTest {
        assertNull(getStoredSafetyNumber(device.copy(pairingSecurity = PairingSecurity.AwaitingConfirmation)))
    }

    @Test
    fun `returns null when the local identity is unavailable`() = runTest {
        val unavailable = object : FingerprintService by fingerprintService {
            override suspend fun getOwnDeviceIdentityBundle(): Outcome<DeviceIdentityBundle> =
                Outcome.Error("local identity unavailable", TransferFailure.GeneralTransferFailure)
        }

        assertNull(GetStoredSafetyNumber(unavailable)(device))
    }

    private fun storedDevice(bundle: DeviceIdentityBundle, fingerprints: FingerprintService) = TrustedDevice(
        name = "desktop",
        fingerprint = fingerprints.fingerprintOf(bundle.rsaSpki),
        lastHost = PAIRING_PEER_HOST,
        hybridPublicKey = Base64.Default.encode(bundle.hybridPublicKey),
        mldsaPublicKey = Base64.Default.encode(bundle.mldsaPublicKey),
        identityDigest = fingerprints.fingerprintOf(bundle.canonicalEncoding()),
        pairingSecurity = PairingSecurity.SignedHybridRequired,
    )
}
