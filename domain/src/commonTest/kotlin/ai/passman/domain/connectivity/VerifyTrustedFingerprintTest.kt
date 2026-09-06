package ai.passman.domain.connectivity

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.DeviceIdentityBundle
import ai.passman.domain.connectivity.model.PairingSecurity
import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.service.FingerprintService
import ai.passman.domain.settings.exception.TransferFailure
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlinx.coroutines.test.runTest

/** The gate every sync session opens with: a stored record resolved by name, and nothing more. */
class VerifyTrustedFingerprintTest {
    private val trustedDevices = FakeTrustedDevices()

    /** Pairing is an explicit ceremony; an address is not a pairing, whatever records carry it. */
    @Test
    fun `an unpaired device is refused even when another pairing holds its address`() = runTest {
        trustedDevices.devices += pairedDevice(name = "laptop")

        val outcome = assertIs<Outcome.Error>(verify(pairedDevice(name = "attacker")))

        assertContains(outcome.message, "attacker")
        assertEquals(TransferFailure.GeneralTransferFailure, outcome.cause)
    }

    /** The chooser's copy can be a whole dialog older than the store, and pairingSecurity moves. */
    @Test
    fun `what comes back is the stored record and not the caller's stale copy`() = runTest {
        trustedDevices.devices += pairedDevice(
            name = "laptop",
            allowedOps = setOf(SyncOps.PASSWORDS),
            pairingSecurity = PairingSecurity.AwaitingConfirmation,
        )

        val verified = assertIs<Outcome.Success<TrustedDevice>>(verify(pairedDevice(name = "laptop"))).value

        assertEquals(PairingSecurity.AwaitingConfirmation, verified.pairingSecurity)
        assertEquals(setOf(SyncOps.PASSWORDS), verified.allowedOps)
    }

    @Test
    fun `two pairings sharing an address are told apart by name`() = runTest {
        trustedDevices.devices += pairedDevice(name = "laptop", fingerprint = "AA")
        trustedDevices.devices += pairedDevice(name = "laptop renamed", fingerprint = "BB")

        val verified = assertIs<Outcome.Success<TrustedDevice>>(verify(pairedDevice(name = "laptop renamed"))).value

        assertEquals("BB", verified.fingerprint)
    }

    /** [UnreachableFingerprints] backs every case here, so the whole class is the regression pin:
     * restoring the deleted plaintext pubkey pre-fetch fails these rather than passing quietly. */
    @Test
    fun `a paired device is admitted without the fingerprint service being touched`() = runTest {
        val stored = pairedDevice(name = "laptop")
        trustedDevices.devices += stored

        assertEquals(stored, assertIs<Outcome.Success<TrustedDevice>>(verify(stored)).value)
    }

    private suspend fun verify(device: TrustedDevice): Outcome<TrustedDevice> =
        verifyTrustedFingerprint(device, trustedDevices, UnreachableFingerprints)

    private fun pairedDevice(
        name: String,
        fingerprint: String = "AA:BB:CC",
        allowedOps: Set<String> = SyncOps.ALL,
        pairingSecurity: PairingSecurity = PairingSecurity.SignedHybridRequired,
    ) = TrustedDevice(
        name = name,
        fingerprint = fingerprint,
        lastHost = PAIRING_PEER_HOST,
        allowedOps = allowedOps,
        pairingSecurity = pairingSecurity,
    )
}

/** Every member fails loudly: the gate resolves a stored record and does nothing cryptographic. */
private object UnreachableFingerprints : FingerprintService {
    override fun digest(bytes: ByteArray): ByteArray = unused("digest")
    override fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray = unused("hmacSha256")
    override fun randomBytes(count: Int): ByteArray = unused("randomBytes")
    override fun fingerprintOf(publicKeyBytes: ByteArray): String = unused("fingerprintOf")
    override suspend fun getOwnFingerprint(): Outcome<String> = unused("getOwnFingerprint")
    override suspend fun fetchPeerFingerprint(host: String, port: Int): Outcome<String> = unused("fetchPeerFingerprint")

    override suspend fun getOwnDeviceIdentityBundle(): Outcome<DeviceIdentityBundle> =
        unused("getOwnDeviceIdentityBundle")

    override suspend fun fetchPeerDeviceIdentityBundle(host: String, port: Int): Outcome<DeviceIdentityBundle> =
        unused("fetchPeerDeviceIdentityBundle")

    override suspend fun pushDeviceIdentityBundle(
        bundle: DeviceIdentityBundle,
        host: String,
        port: Int,
        proofBase64Url: String?,
    ): Outcome<Unit> = unused("pushDeviceIdentityBundle")

    private fun unused(name: String): Nothing = error("the pairing gate must not reach for $name")
}
