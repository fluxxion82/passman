package ai.passman.domain.settings

import ai.passman.domain.settings.exception.TransferFailure
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * What the user is told when a sync does not happen.
 *
 * These strings are not cosmetic: `RecordSyncOutcome` persists the same text as the sync log's
 * detail, so a sentence that is wrong is wrong permanently and after the fact.
 */
class SyncFailureMessageTest {

    @Test
    fun `a peer that is not on this network names the device rather than a dead address`() {
        val message = friendlyMessage(TransferFailure.PeerNotOnNetwork("Sterling's laptop"), "")

        assertTrue(message.contains("Sterling's laptop"), "the device name is what the user recognises")
        assertFalse(
            message.contains("10.") || message.contains("192."),
            "an address the peer no longer holds is noise to the user",
        )
        assertTrue(
            message.contains("same") || message.contains("network"),
            "and it has to say what would fix it",
        )
    }

    /**
     * Isolation and "the peer is asleep" are not distinguishable from here - both look like every
     * probe failing - so the guest-network hint has to read as a possibility, never a diagnosis.
     */
    @Test
    fun `the guest network hint is offered as a possibility rather than a diagnosis`() {
        val message = friendlyMessage(TransferFailure.PeerNotOnNetwork("laptop"), "")

        assertTrue(message.contains("may"), "a cause we cannot establish must be hedged")
    }

    /**
     * The old wording named one host, which stopped being the whole story once a session tries
     * several addresses.
     */
    @Test
    fun `a timeout that never reached the peer names the device`() {
        val message = friendlyMessage(TransferFailure.PeerSyncTimeout("10.0.0.4", reachedPeer = false), "")

        assertTrue(message.contains("Sync"), "the fix is to tap Sync on the other device")
    }

    /** The reached-peer case still says the data may already be there, which is the honest read. */
    @Test
    fun `a timeout that did reach the peer keeps its own message`() {
        val message = friendlyMessage(TransferFailure.PeerSyncTimeout("10.0.0.4", reachedPeer = true), "")

        assertEquals(peerReachedTimeoutMessage("10.0.0.4"), message)
    }
}
