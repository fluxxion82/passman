package ai.passman.domain.connectivity

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.PairingSecurity
import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.settings.exception.TransferFailure
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

/** What a completed ceremony inherits from pairings that share its name or fingerprint.
 * The ownership and replay halves live in `ManualPairingTest`, against the real store. */
class ConfirmDevicePairingTest {
    private val peer = pairingBundle(0x22)
    private val replacedDevice = pairingBundle(0x33)
    private val fingerprintService = FakePairingFingerprints(own = pairingBundle(0x11), peer = peer)
    private val trustedDevices = FakeTrustedDevices()
    private val pendingPairingState = PendingPairingState()
    private val userPreferences = FakePairingUser()
    private val beginDevicePairing =
        BeginDevicePairing(fingerprintService, pendingPairingState, userPreferences)
    private val confirmDevicePairing =
        ConfirmDevicePairing(trustedDevices, fingerprintService, pendingPairingState, userPreferences)

    /** #13. A name is local metadata the user retypes; the key is the device, so the key sets the pin. */
    @Test
    fun `a replacement device under an existing name takes the new pin`() = runTest {
        trustedDevices.devices += storedDevice(fingerprintService.fingerprintOf(replacedDevice.rsaSpki))

        val confirmed = confirmAfterCeremony()

        assertEquals(
            fingerprintService.fingerprintOf(peer.rsaSpki),
            confirmed.fingerprint,
            "keeping the predecessor's pin bricks mTLS for the pairing that just completed",
        )
        assertEquals(PAIRING_PEER_HOST, confirmed.lastHost)
        assertEquals(PairingSecurity.SignedHybridRequired, confirmed.pairingSecurity)
        assertEquals(listOf(confirmed), trustedDevices.devices, "what is handed back is what was stored")
    }

    /** The card consents to an identity, not to a scope, so the grant carries and only narrows. */
    @Test
    fun `a replacement device inherits no history but keeps the narrowed grant`() = runTest {
        trustedDevices.devices += storedDevice(
            fingerprint = fingerprintService.fingerprintOf(replacedDevice.rsaSpki),
            knownHosts = listOf(PAIRING_PEER_HOST, "192.0.2.9"),
            allowedOps = setOf(SyncOps.PASSWORDS),
        )

        val confirmed = confirmAfterCeremony()

        assertEquals(0L, confirmed.lastSyncedAt, "the stamp describes sessions this device never had")
        assertEquals(emptyList<String>(), confirmed.knownHosts, "addresses another device answered on")
        assertEquals(
            setOf(SyncOps.PASSWORDS),
            confirmed.allowedOps,
            "allowedOps is enforced inbound, so widening lets an unseen key push keys into this vault",
        )
    }

    @Test
    fun `a first pairing under an unused name is granted every op`() = runTest {
        val confirmed = confirmAfterCeremony()

        assertEquals(SyncOps.ALL, confirmed.allowedOps)
        assertEquals(0L, confirmed.lastSyncedAt)
        assertEquals(emptyList<String>(), confirmed.knownHosts)
    }

    /** The negative half: the same key re-presented pins to the same value, so nothing is lost. */
    @Test
    fun `an in-place upgrade of the same device keeps its pin and its history`() = runTest {
        val livePin = fingerprintService.fingerprintOf(peer.rsaSpki)
        val syncedOn = listOf("192.0.2.9", "198.51.100.4")
        trustedDevices.devices += storedDevice(
            fingerprint = livePin,
            knownHosts = syncedOn,
            allowedOps = setOf(SyncOps.PASSWORDS),
            pairingSecurity = PairingSecurity.LegacyRsa,
        )

        val confirmed = confirmAfterCeremony()

        assertEquals(livePin, confirmed.fingerprint)
        assertEquals(LAST_SYNCED_AT, confirmed.lastSyncedAt)
        assertEquals(setOf(SyncOps.PASSWORDS), confirmed.allowedOps)
        assertEquals(
            syncedOn,
            confirmed.knownHosts,
            "these are addresses a pinned session reached this very key on; re-pairing is not a move",
        )
        assertEquals(PairingSecurity.SignedHybridRequired, confirmed.pairingSecurity)
    }

    @Test
    fun `re-pairing the same device under a new name replaces it and keeps its history`() = runTest {
        val livePin = fingerprintService.fingerprintOf(peer.rsaSpki)
        val previous = storedDevice(
            fingerprint = livePin,
            name = "desktop at home",
            knownHosts = listOf("192.0.2.9", "198.51.100.4"),
        )
        trustedDevices.devices += previous

        val confirmed = confirmAfterCeremony()

        assertEquals(listOf(confirmed), trustedDevices.devices)
        assertEquals(DEVICE_NAME, confirmed.name)
        assertEquals(PAIRING_PEER_HOST, confirmed.lastHost)
        assertEquals(previous.knownHosts, confirmed.knownHosts)
        assertEquals(previous.lastSyncedAt, confirmed.lastSyncedAt)
    }

    @Test
    fun `the new pairing keeps only ops allowed by every predecessor`() = runTest {
        trustedDevices.devices += storedDevice(
            fingerprint = fingerprintService.fingerprintOf(replacedDevice.rsaSpki),
            allowedOps = setOf(SyncOps.PASSWORDS, SyncOps.PGP),
        )
        trustedDevices.devices += storedDevice(
            fingerprint = fingerprintService.fingerprintOf(peer.rsaSpki),
            name = "desktop at home",
            allowedOps = setOf(SyncOps.PASSWORDS, SyncOps.KEYSTORE),
        )

        val confirmed = confirmAfterCeremony()

        assertEquals(setOf(SyncOps.PASSWORDS), confirmed.allowedOps)
    }

    @Test
    fun `duplicate pairings contribute distinct hosts in sync recency order up to the cap`() = runTest {
        val livePin = fingerprintService.fingerprintOf(peer.rsaSpki)
        val older = storedDevice(
            fingerprint = livePin,
            name = "desktop at home",
            knownHosts = listOf("192.0.2.4", "192.0.2.2", "192.0.2.1"),
        )
        val newer = storedDevice(
            fingerprint = livePin,
            name = "desktop at work",
            knownHosts = listOf("192.0.2.5", "192.0.2.4", "192.0.2.3"),
        ).copy(lastSyncedAt = LAST_SYNCED_AT + 1)
        trustedDevices.devices += listOf(older, newer)

        val confirmed = confirmAfterCeremony()

        assertEquals(
            listOf("192.0.2.5", "192.0.2.4", "192.0.2.3", "192.0.2.2", "192.0.2.1")
                .take(TrustedDevice.MAX_KNOWN_HOSTS),
            confirmed.knownHosts,
        )
        assertEquals(newer.lastSyncedAt, confirmed.lastSyncedAt)
    }

    @Test
    fun `a device name of only whitespace is refused with the exchange left to spend`() = runTest {
        assertIs<Outcome.Success<PendingPairing>>(
            beginDevicePairing(BeginDevicePairing.Parameters(host = PAIRING_PEER_HOST)),
        )

        val outcome = assertIs<Outcome.Error>(confirmDevicePairing(ConfirmDevicePairing.Parameters("   ")))

        assertEquals(TransferFailure.GeneralTransferFailure, outcome.cause)
        assertTrue(trustedDevices.devices.isEmpty())
        assertNotNull(pendingPairingState.active(PAIRING_OWNER), "a mistyped name costs no ceremony")
    }

    /** A refused write is kept so Confirm can be pressed again; bytes nothing can read are not. */
    @Test
    fun `a peer bundle that will not decode drops the exchange rather than offering a retry`() = runTest {
        pendingPairingState.replace(
            PendingPairing(
                peerBundleBytes = "{}".encodeToByteArray(),
                safetyNumber = "00000 00000 00000 00000 00000 00000 00000 00000 00000 00000 00000 00000",
                peerAddress = PAIRING_PEER_HOST,
            ),
            PAIRING_OWNER,
        )

        assertIs<Outcome.Error>(confirmDevicePairing(ConfirmDevicePairing.Parameters(DEVICE_NAME)))

        assertTrue(trustedDevices.devices.isEmpty())
        assertNull(pendingPairingState.active(PAIRING_OWNER))
    }

    private suspend fun confirmAfterCeremony(): TrustedDevice {
        assertIs<Outcome.Success<PendingPairing>>(
            beginDevicePairing(BeginDevicePairing.Parameters(host = PAIRING_PEER_HOST)),
        )
        return assertIs<Outcome.Success<TrustedDevice>>(
            confirmDevicePairing(ConfirmDevicePairing.Parameters(DEVICE_NAME)),
        ).value
    }

    private fun storedDevice(
        fingerprint: String,
        name: String = DEVICE_NAME,
        knownHosts: List<String> = emptyList(),
        allowedOps: Set<String> = SyncOps.ALL,
        pairingSecurity: PairingSecurity = PairingSecurity.SignedHybridRequired,
    ) = TrustedDevice(
        name = name,
        fingerprint = fingerprint,
        lastHost = "192.0.2.9",
        knownHosts = knownHosts,
        lastSyncedAt = LAST_SYNCED_AT,
        allowedOps = allowedOps,
        pairingSecurity = pairingSecurity,
    )

    private companion object {
        const val DEVICE_NAME = "desktop"
        const val LAST_SYNCED_AT = 1_700_000_000_000L
    }
}
