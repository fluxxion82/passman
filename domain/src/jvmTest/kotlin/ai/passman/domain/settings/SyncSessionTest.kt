@file:OptIn(ExperimentalCoroutinesApi::class)

package ai.passman.domain.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.PairingOwner
import ai.passman.domain.connectivity.model.DeviceIdentityBundle
import ai.passman.domain.connectivity.model.PairingSecurity
import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.repository.TrustedDevicesRepository
import ai.passman.domain.connectivity.service.FingerprintService
import ai.passman.domain.connectivity.service.PeerProbe
import ai.passman.domain.connectivity.service.ProbeResult
import ai.passman.domain.settings.exception.TransferFailure
import ai.passman.domain.settings.model.LocalAddress
import ai.passman.domain.settings.model.ReconcileAction
import ai.passman.domain.settings.model.SyncSessionState
import ai.passman.domain.settings.repository.SyncSessionLease
import ai.passman.domain.settings.repository.TransferRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * Characterization tests for [runSyncSession], the bilateral Sync Mode state machine.
 *
 * Every test drives the session with a clock backed by the coroutine test scheduler, so the
 * 3s retry ticks, the elapsed-seconds counter and the 60s deadline all agree with virtual time
 * and the whole 60s window costs no wall time.
 */
class SyncSessionTest {

    // region: test cases

    /**
     * The pairing gate is purely "is the *chosen record* still in the trusted-device table?" -
     * `verifyTrustedFingerprint` no longer compares fingerprints at all (mTLS SPKI pinning binds the
     * channel instead), so there is no fingerprint-mismatch branch left to characterize here. It
     * matches on [TrustedDevice.name], the store's identity key, rather than on the address, which
     * two records can legitimately share.
     */
    @Test
    fun `unpaired device is refused before any push or server start`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(
            transfer = transfer,
            trusted = FakeTrustedDevices(device = null),
            push = push,
            pull = pull,
        ).toList()

        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.Error(
                    TransferFailure.GeneralTransferFailure,
                    "device not paired: ${PAIRED_DEVICE.name}",
                ),
            ),
            states,
        )
        assertEquals(0, push.calls, "push must not run for an unpaired device")
        assertEquals(0, pull.calls, "pull must not run for an unpaired device")
        assertEquals(0, transfer.leasesTaken, "server must not start for an unpaired device")
        assertEquals(
            0,
            transfer.leasesReleased,
            "the finally must not release a lease this session never took - the server is refcounted, " +
                "and a stop here with no matching start would steal a lease from a sibling artifact " +
                "session (pgp/keystore) still using the shared server",
        )
        assertEquals(0L, testScheduler.currentTime, "a refusal must not consume any of the window")
    }

    @Test
    fun `duplicate pairing is refused before any probe or server start`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", Outcome.Success(Unit), onCall = { transfer.completeHandshake() })
        val pull = Script("pull", Outcome.Success(Unit))
        val probe = ScriptedProbe { ProbeResult.PeerConfirmed }
        val failure = TransferFailure.DuplicatePairing(PAIRED_DEVICE.name, listOf(SAME_FINGERPRINT_TWIN.name))

        val states = session(
            transfer = transfer,
            trusted = FakeTrustedDevices(PAIRED_DEVICE, SAME_FINGERPRINT_TWIN),
            push = push,
            pull = pull,
            probe = probe,
        ).toList()

        val message = friendlyMessage(failure, "")
        assertEquals(listOf(SyncSessionState.Idle, SyncSessionState.Error(failure, message)), states)
        assertTrue(PAIRED_DEVICE.name in message)
        assertTrue(SAME_FINGERPRINT_TWIN.name in message)
        assertTrue("Settings > Trusted Devices" in message)
        assertEquals(0, probe.totalCalls)
        assertEquals(0, push.calls)
        assertEquals(0, pull.calls)
        assertEquals(0, transfer.leasesTaken)
        assertEquals(0, transfer.leasesReleased)
        assertEquals(0L, testScheduler.currentTime)
    }

    @Test
    fun `first-try success runs push then pull then holds for handshake`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", Outcome.Success(Unit), onCall = {
            assertEquals(1, transfer.leasesTaken, "the peer can only handshake once our server is up")
            transfer.completeHandshake()
        })
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(transfer, push = push, pull = pull).toList()

        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.Syncing(HOST),
                SyncSessionState.Success(HOST),
            ),
            states,
        )
        assertEquals(1, push.calls)
        assertEquals(1, pull.calls)
        assertEquals(1, transfer.leasesTaken)
        assertEquals(1, transfer.leasesReleased)
        assertEquals(
            0L,
            testScheduler.currentTime,
            "a handshake that completed during Phase A must release Phase B without burning the deadline",
        )
    }

    @Test
    fun `peer-unreachable retries every three seconds and reports elapsed`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script(
            "push",
            unreachable(),
            unreachable(),
            Outcome.Success(Unit),
            onCall = { call -> if (call == 2) transfer.completeHandshake() },
        )
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(transfer, push = push, pull = pull).toList()

        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 57),
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 54),
                SyncSessionState.Syncing(HOST),
                SyncSessionState.Success(HOST),
            ),
            states,
        )
        assertEquals(3, push.calls, "two retries plus the successful attempt")
        assertEquals(1, pull.calls)
        assertEquals(6_000L, testScheduler.currentTime, "two retry intervals of 3s each")
        assertEquals(1, transfer.leasesTaken)
        assertEquals(1, transfer.leasesReleased)
    }

    @Test
    fun `non-retryable push error stops immediately`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", Outcome.Error("no public key", TransferFailure.PublicKeyFetchFailure))
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(transfer, push = push, pull = pull).toList()

        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.Error(TransferFailure.PublicKeyFetchFailure, "no public key"),
            ),
            states,
        )
        assertEquals(1, push.calls, "a non-retryable failure must not be retried")
        assertEquals(0, pull.calls)
        assertEquals(0L, testScheduler.currentTime, "no retry delay may be consumed")
        assertEquals(1, transfer.leasesTaken)
        assertEquals(1, transfer.leasesReleased)
    }

    @Test
    fun `pull failure after successful push emits error not success`() = runTest {
        val transfer = FakeTransferRepository()
        val trusted = FakeTrustedDevices(PAIRED_DEVICE)
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", Outcome.Error("pull blew up", TransferFailure.GeneralTransferFailure))

        val states = session(transfer, trusted = trusted, push = push, pull = pull).toList()

        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.Syncing(HOST),
                SyncSessionState.Error(TransferFailure.GeneralTransferFailure, "pull blew up"),
            ),
            states,
        )
        assertTrue(
            states.none { it is SyncSessionState.Success },
            "a failed pull must never report success",
        )
        assertEquals(1, push.calls)
        assertEquals(1, pull.calls)
        assertEquals(1, transfer.leasesTaken)
        assertEquals(1, transfer.leasesReleased)
        assertNull(
            trusted.lastSyncStamp,
            "a failed pull after a successful push must never stamp the device",
        )
    }

    /**
     * Obligation 1 (rewrite) / obligation 4 (new): this used to pin the opposite - a PeerUnreachable
     * pull failure was terminal on the first attempt, with `pull.calls == 1` and
     * `currentTime == 0L`. That was backwards: a pull only runs after a *successful* push to the
     * same host and port, which proves the peer's server was accepting milliseconds earlier, so a
     * ConnectException on the pull means the peer's server went down in the teardown window between
     * our push and our pull - not that it never came up. That is recoverable exactly the way a
     * push-side PeerUnreachable is, so it now retries on the same 3s cadence out of the same shared
     * deadline, and eventually reaches Success once the peer's server is back.
     *
     * Also pins obligation 9 (what the pull retries emit): no AwaitingPeer state reappears between
     * Syncing and Success. Re-emitting AwaitingPeer - the "waiting to even start" state - after
     * Syncing would visibly regress the UI backwards, so the pull retries are silent.
     */
    @Test
    fun `peer-unreachable pull failure retries and succeeds on a later attempt`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", Outcome.Success(Unit), onCall = { transfer.completeHandshake() })
        val pull = Script("pull", unreachable(), unreachable(), Outcome.Success(Unit))

        val states = session(transfer, push = push, pull = pull).toList()

        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.Syncing(HOST),
                SyncSessionState.Success(HOST),
            ),
            states,
            "no AwaitingPeer must reappear while the pull retries - Syncing stays the last visible state",
        )
        assertEquals(
            1,
            push.calls,
            "a retried pull must not re-push - re-running the push would re-stage a temp file on the " +
                "peer and raise a spurious reconcile conflict for data that already arrived once",
        )
        assertEquals(3, pull.calls, "two retries plus the successful attempt")
        assertEquals(6_000L, testScheduler.currentTime, "two pull retry intervals of 3s each")
        assertEquals(1, transfer.leasesTaken)
        assertEquals(1, transfer.leasesReleased)
    }

    /**
     * Obligation 6: only [TransferFailure.PeerUnreachable] retries on the pull side. Everything
     * else - a decrypt failure, an unpaired host, a refused handshake - is an answer, not an
     * absence, and stays terminal on the very first attempt exactly like a non-retryable push
     * error already does.
     */
    @Test
    fun `non-peer-unreachable pull failure stays terminal on the first attempt`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", Outcome.Error("no hybrid key", TransferFailure.PublicKeyFetchFailure))

        val states = session(transfer, push = push, pull = pull).toList()

        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.Syncing(HOST),
                SyncSessionState.Error(TransferFailure.PublicKeyFetchFailure, "no hybrid key"),
            ),
            states,
        )
        assertEquals(1, push.calls)
        assertEquals(1, pull.calls, "a non-PeerUnreachable pull failure must not be retried")
        assertEquals(0L, testScheduler.currentTime, "no retry delay may be consumed")
        assertEquals(1, transfer.leasesTaken)
        assertEquals(1, transfer.leasesReleased)
    }

    /**
     * Obligation 7: a PeerUnreachable pull retries, but the moment a later attempt comes back with
     * a *different*, non-retryable failure, the loop must stop immediately rather than keep
     * retrying (which would misreport the real failure as more unreachability) or paper over it as
     * another PeerUnreachable tick.
     */
    @Test
    fun `a peer-unreachable pull followed by a non-retryable error terminates mid-retry`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script(
            "pull",
            unreachable(),
            unreachable(),
            Outcome.Error("payload did not decrypt", TransferFailure.GeneralTransferFailure),
        )

        val states = session(transfer, push = push, pull = pull).toList()

        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.Syncing(HOST),
                SyncSessionState.Error(TransferFailure.GeneralTransferFailure, "payload did not decrypt"),
            ),
            states,
            "no AwaitingPeer reappears during the retries, and the final error is the real one, not PeerUnreachable",
        )
        assertEquals(1, push.calls, "still must not re-push")
        assertEquals(3, pull.calls, "two retries, then the non-retryable failure that stops the loop")
        assertEquals(6_000L, testScheduler.currentTime, "two pull retry intervals of 3s each before stopping")
        assertEquals(1, transfer.leasesTaken)
        assertEquals(1, transfer.leasesReleased)
    }

    /**
     * Obligation 8: pull retries spend the *same* 60s budget the push retries would have, not a
     * fresh one of their own - a push that succeeds immediately leaves the full window for the
     * pull to retry in, and it still times out at t=60s, not t=120s.
     *
     * This is also the case the "tell the truth on timeout" fix exists for: the push succeeded, so
     * the peer's server demonstrably came up and our vault may already be sitting on it. Reporting
     * that as `PeerSyncTimeout(reachedPeer = false)` / "did not enter sync mode" would be exactly
     * the false permanent record the sync activity log must not persist - see obligation 14 in
     * `SyncOutcomeRecordingTest` for the log-persistence side of this.
     *
     * Also pins obligation 9 alongside the earlier retry-then-succeed test: nothing but Idle,
     * AwaitingPeer(0) and Syncing precedes the terminal state, however many pull attempts it took.
     */
    @Test
    fun `pull retries share the session deadline and a reached-then-lost timeout tells the truth`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", unreachable(), repeatLast = true)

        val states = session(transfer, push = push, pull = pull).toList()

        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.Syncing(HOST),
                SyncSessionState.Error(
                    TransferFailure.PeerSyncTimeout(HOST, reachedPeer = true),
                    "Reached $HOST and pushed, but lost the connection before the pull confirmed it. " +
                        "Your data may already be on the peer.",
                ),
            ),
            states,
        )
        assertEquals(1, push.calls, "the push succeeded once and is never retried once pushSucceeded is true")
        assertEquals(20, pull.calls, "one pull attempt per 3s tick across the full 60s window")
        assertEquals(
            60_000L,
            testScheduler.currentTime,
            "the pull retries spent the whole shared deadline, not a second 60s window of their own",
        )
        assertEquals(1, transfer.leasesTaken)
        assertEquals(1, transfer.leasesReleased)
    }

    @Test
    fun `timeout emits PeerSyncTimeout after sixty seconds`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", unreachable(), repeatLast = true)
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(transfer, push = push, pull = pull).toList()

        val expected = buildList {
            add(SyncSessionState.Idle)
            add(SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60))
            for (remaining in 57 downTo 0 step 3) {
                add(SyncSessionState.AwaitingPeer(HOST, remainingSeconds = remaining))
            }
            add(SyncSessionState.Error(TransferFailure.PeerSyncTimeout(HOST), "peer is down"))
        }
        assertEquals(expected, states)

        val terminal = assertIs<SyncSessionState.Error>(states.last())
        assertIs<TransferFailure.PeerSyncTimeout>(terminal.failure)
        assertEquals(20, push.calls, "one push per 3s tick across the 60s window")
        assertEquals(0, pull.calls)
        assertEquals(60_000L, testScheduler.currentTime, "the session must run exactly to the deadline")
        assertEquals(1, transfer.leasesTaken)
        assertEquals(1, transfer.leasesReleased)
    }

    /**
     * Obligation 2 (rewrite): a slow push attempt can leave a naive, unconditional 3s retry delay
     * straddling the deadline - the attempt fails at t=58s, an unclamped delay would land at t=61s,
     * and the elapsed counter would read 61. `retryDelayMs` clamps the sleep itself to whatever
     * remains of the deadline, so the loop can no longer overrun it at all: this scenario now ends
     * *at* the deadline (t=60s) rather than 1s past it, and the old cosmetic
     * `elapsed.coerceAtMost(SYNC_TIMEOUT_SECONDS)` at the emit site is gone because there is nothing
     * left for it to clamp.
     */
    @Test
    fun `a retry delay crossing the deadline clamps the final tick and then times out`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script(
            "push",
            unreachable(),
            unreachable(),
            unreachable(),
            // Third attempt hangs until t=58s, so an unclamped retry delay would expire at t=61s.
            onCall = { call -> if (call == 2) delay(52_000) },
        )
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(transfer, push = push, pull = pull).toList()

        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 57),
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 54),
                // The clamped delay lands exactly at the deadline, not past it.
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 0),
                SyncSessionState.Error(TransferFailure.PeerSyncTimeout(HOST, reachedPeer = false), "peer is down"),
            ),
            states,
        )
        assertEquals(3, push.calls, "the loop must not attempt another push once the deadline has passed")
        assertEquals(0, pull.calls)
        assertEquals(1, transfer.leasesTaken)
        assertEquals(1, transfer.leasesReleased)
        assertEquals(
            60_000L,
            testScheduler.currentTime,
            "the clamped retry delay can no longer carry the session past its own deadline",
        )
    }

    /**
     * Obligation 3 (rewrite): this used to pin the opposite - a thrown [IllegalStateException]
     * propagated out of the flow to the collector. That was a real hazard: `runSyncSession` is
     * collected in `viewModelScope.launch { }` with no catch downstream
     * (`PasswordHomeViewModel.startSession`), so an uncaught exception there kills the process
     * rather than showing an error. A failed bind is now caught, reported as
     * [SyncSessionState.Error], and the flow ends normally instead.
     *
     * It must also not release a lease: [FakeTransferRepository.startTransferServer] mirrors
     * production's `FileTransferRepository`, which rolls its own lease back internally before
     * throwing, so this session was never holding one. Releasing anyway - on the
     * old, unrefcounted-era assumption that "we tried to start, therefore we must stop" - would
     * release a lease that belongs to whichever sibling artifact session (pgp/keystore) is still
     * using the shared server.
     */
    @Test
    fun `a failing startTransferServer emits Error, releases no lease, and never propagates`() = runTest {
        val transfer = FakeTransferRepository(
            startFailure = IllegalStateException("transfer server refused to bind"),
        )
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(transfer, push = push, pull = pull).toList()

        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.Error(
                    TransferFailure.GeneralTransferFailure,
                    "transfer server refused to bind",
                ),
            ),
            states,
            "a failed server start must surface as a terminal Error, not AwaitingPeer or a thrown exception",
        )
        assertEquals(1, transfer.leasesTaken)
        assertEquals(
            0,
            transfer.leasesReleased,
            "a failed start already rolled its own lease back internally - stopping again would " +
                "release a lease this session never held, stealing one from a sibling session",
        )
        assertEquals(0, push.calls, "no push may run without a receive server")
        assertEquals(0, pull.calls)
    }

    // A holder owned by the Flow instance let the second collection overwrite the first's handle:
    // the first released the second's lease, and the first's stayed in `epochs` for good.
    @Test
    fun `two concurrent collections of one flow each release their own lease`() = runTest {
        val transfer = FakeTransferRepository()
        val gate = CompletableDeferred<Unit>()
        val push = Script(
            "push",
            Outcome.Success(Unit),
            Outcome.Success(Unit),
            onCall = { call ->
                if (call == 0) gate.await() else gate.complete(Unit)
                transfer.completeHandshake()
            },
        )
        val pull = Script("pull", Outcome.Success(Unit), Outcome.Success(Unit))
        val flow = session(transfer, push = push, pull = pull)

        val first = launch { flow.toList() }
        val second = launch { flow.toList() }
        first.join()
        second.join()

        assertEquals(2, transfer.leasesTaken, "each collection takes its own lease")
        assertEquals(2, transfer.leasesReleased, "and releases exactly it, never a sibling's twice")
        assertTrue(transfer.live.isEmpty(), "no epoch may outlive the collection that minted it")
    }

    // Blind to this, a device the user never chose could end this lease's hold under a live peer.
    @Test
    fun `the lease names the stored record's fingerprint as its peer`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", Outcome.Success(Unit), onCall = { transfer.completeHandshake() })
        val pull = Script("pull", Outcome.Success(Unit))

        session(transfer, push = push, pull = pull).toList()

        assertEquals(listOf(PAIRED_DEVICE.fingerprint), transfer.peersNamed)
    }

    /**
     * Review finding: `started` is declared outside `flow { }` so `onCompletion` can see it across
     * that lambda boundary, but that makes it a variable of the returned Flow *instance* rather
     * than of one collection - and a cold flow has to behave the same on its second collection as
     * its first (`recordingOutcomes` documents the identical shape for its own `terminalRecorded`
     * flag, in `SyncPasswords.kt`). This collects the very same [Flow] twice: the first collection
     * starts the server and completes normally, and only the second turns unpaired - so if the
     * `.onStart { started = false }` reset were ever removed, the stale `true` left over from the
     * first collection would make `onCompletion` release a lease the second collection never took,
     * stealing one from whichever sibling artifact session (pgp/keystore) is still using the
     * shared server.
     */
    @Test
    fun `a second collection that never starts the server does not release the first's lease`() = runTest {
        val transfer = FakeTransferRepository()
        val trusted = ToggleableTrustedDevices(PAIRED_DEVICE)
        val push = Script("push", Outcome.Success(Unit), onCall = { transfer.completeHandshake() })
        val pull = Script("pull", Outcome.Success(Unit))

        val flow = session(transfer, trusted = trusted, push = push, pull = pull)

        val first = flow.toList()
        assertIs<SyncSessionState.Success>(first.last(), "the first collection must start and finish normally")
        assertEquals(1, transfer.leasesTaken)
        assertEquals(1, transfer.leasesReleased, "the first collection's own lease must be released")

        // Second collection of the exact same Flow instance - this time verification fails before
        // the server is ever started.
        trusted.paired = false
        val second = flow.toList()

        assertIs<SyncSessionState.Error>(second.last())
        assertEquals(1, transfer.leasesTaken, "a verify failure must never start the server")
        assertEquals(
            1,
            transfer.leasesReleased,
            "the second collection never started the server, so its finally must not release a " +
                "lease it never took - a holder carried over from the first collection would " +
                "otherwise leak exactly that release",
        )
    }

    @Test
    fun `cancellation during await still stops the server`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", unreachable(), repeatLast = true)
        val pull = Script("pull", Outcome.Success(Unit))

        val states = mutableListOf<SyncSessionState>()
        val job = launch { session(transfer, push = push, pull = pull).toList(states) }

        testScheduler.advanceTimeBy(4_000)
        testScheduler.runCurrent()
        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 57),
            ),
            states,
        )
        assertEquals(1, transfer.leasesTaken)
        assertEquals(0, transfer.leasesReleased, "server stays up while the session is still awaiting")

        job.cancelAndJoin()

        assertEquals(1, transfer.leasesReleased, "cancellation must still tear the server down exactly once")
        assertEquals(0, pull.calls)
    }

    @Test
    fun `phase B releases when handshake completes`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", Outcome.Success(Unit))

        val states = mutableListOf<SyncSessionState>()
        val job = launch { session(transfer, push = push, pull = pull).toList(states) }

        testScheduler.runCurrent()
        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.Syncing(HOST),
                SyncSessionState.Success(HOST),
            ),
            states,
        )
        assertEquals(1, push.calls)
        assertEquals(1, pull.calls)
        assertEquals(1, transfer.leasesTaken)
        assertFalse(job.isCompleted, "phase B must hold the server open for the slower peer")

        testScheduler.advanceTimeBy(10_000)
        testScheduler.runCurrent()
        assertFalse(job.isCompleted, "still holding while the peer has not handshaked")
        assertEquals(0, transfer.leasesReleased)

        transfer.completeHandshake()
        testScheduler.runCurrent()

        assertTrue(job.isCompleted, "a completed handshake must release the hold early")
        assertEquals(10_000L, testScheduler.currentTime, "released well before the 60s deadline")
        assertEquals(1, transfer.leasesReleased)
        assertEquals(
            1,
            transfer.stagedVaultDrops,
            "#125: a completed handshake is what authorises dropping this peer's staged vault",
        )
        assertEquals(1, push.calls, "phase B must not re-drive the transfer")
        assertEquals(1, pull.calls, "phase B must not re-drive the transfer")
        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.Syncing(HOST),
                SyncSessionState.Success(HOST),
            ),
            states,
            "phase B emits nothing of its own",
        )
    }

    @Test
    fun `phase B falls back to the deadline when handshake never completes`() = runTest {
        val transfer = FakeTransferRepository()
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", Outcome.Success(Unit))

        val states = mutableListOf<SyncSessionState>()
        val job = launch { session(transfer, push = push, pull = pull).toList(states) }

        testScheduler.runCurrent()
        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.Syncing(HOST),
                SyncSessionState.Success(HOST),
            ),
            states,
        )
        assertEquals(1, transfer.leasesTaken)

        testScheduler.advanceTimeBy(59_999)
        testScheduler.runCurrent()
        assertFalse(job.isCompleted, "the hold must last until the 60s deadline")
        assertEquals(0, transfer.leasesReleased)

        testScheduler.advanceUntilIdle()

        assertTrue(job.isCompleted)
        assertEquals(60_000L, testScheduler.currentTime, "the hold ends exactly at the deadline")
        assertEquals(1, transfer.leasesReleased)
        assertEquals(
            0,
            transfer.stagedVaultDrops,
            "#125: a hold that timed out proves nothing about who staged what - never drop on it",
        )
        assertEquals(1, push.calls, "a timed-out hold must not re-drive the transfer")
        assertEquals(1, pull.calls, "a timed-out hold must not re-drive the transfer")
        assertEquals(
            listOf(
                SyncSessionState.Idle,
                SyncSessionState.AwaitingPeer(HOST, remainingSeconds = 60),
                SyncSessionState.Syncing(HOST),
                SyncSessionState.Success(HOST),
            ),
            states,
            "a timed-out hold is silent - Success stays the terminal state",
        )
    }

    @Test
    fun `successful session stamps the paired device with host and virtual sync time`() = runTest {
        val transfer = FakeTransferRepository()
        val trusted = FakeTrustedDevices(PAIRED_DEVICE)
        val push = Script(
            "push",
            unreachable(),
            unreachable(),
            Outcome.Success(Unit),
            onCall = { call -> if (call == 2) transfer.completeHandshake() },
        )
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(transfer, trusted = trusted, push = push, pull = pull).toList()

        assertIs<SyncSessionState.Success>(states.last())
        assertEquals(
            Triple(PAIRED_DEVICE.name, HOST, 6_000L),
            trusted.lastSyncStamp,
            "success after two 3s retries must stamp the device with the host and the virtual clock reading",
        )
    }

    @Test
    fun `failed session leaves the last-sync stamp untouched`() = runTest {
        val transfer = FakeTransferRepository()
        val trusted = FakeTrustedDevices(device = null)
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(transfer, trusted = trusted, push = push, pull = pull).toList()

        assertIs<SyncSessionState.Error>(states.last())
        assertNull(trusted.lastSyncStamp, "a refused session must never stamp a device")
    }

    /**
     * The chooser reads the trusted-device list once, when it opens. Anything that changes a
     * pairing after that — most importantly a peer's keys being marked for re-verification — leaves
     * the record the user taps older than the store. Since the sync client dispatches on
     * `pairingSecurity` and pins `fingerprint`, running a session on the tapped copy would act on a
     * pairing state the store had already moved past.
     */
    @Test
    fun `the session runs on the stored record, not the chooser's copy of it`() = runTest {
        val transfer = FakeTransferRepository()
        val reverified = PAIRED_DEVICE.copy(pairingSecurity = PairingSecurity.AwaitingConfirmation)
        val trusted = FakeTrustedDevices(reverified)
        val push = Script("push", Outcome.Success(Unit), onCall = { transfer.completeHandshake() })
        val pull = Script("pull", Outcome.Success(Unit))

        session(
            transfer,
            trusted = trusted,
            push = push,
            pull = pull,
            // The stale copy the chooser handed over, still claiming the old pairing state.
            device = PAIRED_DEVICE,
        ).toList()

        assertEquals(
            PairingSecurity.AwaitingConfirmation,
            push.lastDevice?.pairingSecurity,
            "push was handed the chooser's stale copy; a pairing marked for re-verification " +
                "would sync anyway",
        )
        assertEquals(PairingSecurity.AwaitingConfirmation, pull.lastDevice?.pairingSecurity)
    }

    /** A first-match lookup by address would stamp [SAME_HOST_DECOY], which is stored first. */
    @Test
    fun `a successful session stamps the device it was given, not another record sharing its host`() = runTest {
        val transfer = FakeTransferRepository()
        val trusted = FakeTrustedDevices(SAME_HOST_DECOY, PAIRED_DEVICE)
        val push = Script("push", Outcome.Success(Unit), onCall = { transfer.completeHandshake() })
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(
            transfer,
            trusted = trusted,
            push = push,
            pull = pull,
            device = PAIRED_DEVICE,
        ).toList()

        assertIs<SyncSessionState.Success>(states.last())
        assertEquals(
            Triple(PAIRED_DEVICE.name, HOST, 0L),
            trusted.lastSyncStamp,
            "the stamp must name the record the session was given - a by-host lookup would have " +
                "stamped '${SAME_HOST_DECOY.name}' instead and left the tapped device unstamped",
        )
    }

    /**
     * The gate is on the chosen record, not on its address. Only the decoy is still paired here —
     * the record the user chose has since been removed — so the address is still claimed by
     * *something*. An address-based gate would wave this session through on the strength of a
     * pairing nobody selected, and everything after it (the SPKI pin, the stamp, the log row) would
     * then be acting for that other pairing.
     */
    @Test
    fun `the pairing gate follows the chosen record, not another pairing at the same address`() = runTest {
        val transfer = FakeTransferRepository()
        val trusted = FakeTrustedDevices(SAME_HOST_DECOY)
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(
            transfer,
            trusted = trusted,
            push = push,
            pull = pull,
            device = PAIRED_DEVICE,
        ).toList()

        assertEquals(
            SyncSessionState.Error(
                TransferFailure.GeneralTransferFailure,
                "device not paired: ${PAIRED_DEVICE.name}",
            ),
            states.last(),
        )
        assertEquals(0, push.calls, "an unpaired record must not sync just because its old address is still claimed")
        assertEquals(0, transfer.leasesTaken)
        assertNull(trusted.lastSyncStamp)
    }

    // endregion

    // region: address resolution

    /**
     * A multi-homed peer answers on *both* its addresses. Pushing to each would land the vault
     * twice: the second upload re-enters the peer's staging path, raises a conflict against the copy
     * the first just delivered, and the user is asked to reconcile their own duplicate.
     *
     * Every candidate here confirms, so the assertion is that only one of them is ever dialled -
     * resolution stops at the first answer rather than collecting them.
     */
    @Test
    fun `an address that answers stops the search and is pushed to once`() = runTest {
        val device = PAIRED_DEVICE.copy(knownHosts = listOf(SECOND_HOST))
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", Outcome.Success(Unit))

        session(
            transfer = FakeTransferRepository(),
            trusted = FakeTrustedDevices(device),
            push = push,
            pull = pull,
            device = device,
            probe = ScriptedProbe { ProbeResult.PeerConfirmed },
        ).toList()

        assertEquals(1, push.calls, "one push, whatever answered")
        assertEquals(HOST, push.lastDevice?.lastHost, "and to the first address that confirmed")
    }

    /** The resolved address is what the transport dials, not the stored one. */
    @Test
    fun `push and pull are handed the address that answered`() = runTest {
        val device = PAIRED_DEVICE.copy(knownHosts = listOf(SECOND_HOST))
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", Outcome.Success(Unit))

        session(
            transfer = FakeTransferRepository(),
            trusted = FakeTrustedDevices(device),
            push = push,
            pull = pull,
            device = device,
            probe = ScriptedProbe { host -> if (host == SECOND_HOST) ProbeResult.PeerConfirmed else ProbeResult.Unreachable },
        ).toList()

        assertEquals(SECOND_HOST, push.lastDevice?.lastHost)
        assertEquals(SECOND_HOST, pull.lastDevice?.lastHost)
        assertEquals(PAIRED_DEVICE.name, push.lastDevice?.name, "identity is still the record the user chose")
    }

    /**
     * A completed handshake that then refuses the request is still proof the peer is there - k2k
     * reports any non-200 as a null body, and the server refuses that route outright for a pairing
     * awaiting re-verification.
     */
    @Test
    fun `a peer that answers without a key still resolves`() = runTest {
        val push = Script("push", Outcome.Success(Unit))
        val pull = Script("pull", Outcome.Success(Unit))

        val states = session(
            transfer = FakeTransferRepository(),
            push = push,
            pull = pull,
            probe = ScriptedProbe { ProbeResult.PeerPresentNoKey },
        ).toList()

        assertEquals(1, push.calls)
        assertIs<SyncSessionState.Success>(states.last())
    }

    /** A refused pin is an answer. Retrying it would spend the budget on a known wrong address. */
    @Test
    fun `an address that proves it is not the peer is never probed twice`() = runTest {
        val device = PAIRED_DEVICE.copy(knownHosts = listOf(SECOND_HOST))
        val probe = ScriptedProbe { host ->
            if (host == HOST) ProbeResult.NotPeer else ProbeResult.Unreachable
        }

        session(
            transfer = FakeTransferRepository(),
            trusted = FakeTrustedDevices(device),
            push = Script("push", Outcome.Success(Unit)),
            pull = Script("pull", Outcome.Success(Unit)),
            device = device,
            probe = probe,
        ).toList()

        assertEquals(1, probe.callsFor(HOST), "a refused pin is dropped for the session")
    }

    /** Once a host is proven live the session stays on it; a pull retry must not re-resolve. */
    @Test
    fun `a pull retry does not probe again`() = runTest {
        val probe = ScriptedProbe { ProbeResult.PeerConfirmed }

        session(
            transfer = FakeTransferRepository(),
            push = Script("push", Outcome.Success(Unit)),
            pull = Script("pull", unreachable(), Outcome.Success(Unit)),
            probe = probe,
        ).toList()

        assertEquals(1, probe.totalCalls, "the host is proven; re-resolving could switch it mid-session")
    }

    @Test
    fun `the stamp records the address that worked`() = runTest {
        val device = PAIRED_DEVICE.copy(knownHosts = listOf(SECOND_HOST))
        val trusted = FakeTrustedDevices(device)

        session(
            transfer = FakeTransferRepository(),
            trusted = trusted,
            push = Script("push", Outcome.Success(Unit)),
            pull = Script("pull", Outcome.Success(Unit)),
            device = device,
            probe = ScriptedProbe { host -> if (host == SECOND_HOST) ProbeResult.PeerConfirmed else ProbeResult.Unreachable },
        ).toList()

        assertEquals(SECOND_HOST, trusted.lastSyncStamp?.second, "not the address we started from")
    }

    /**
     * Nothing stored belongs to a network this device is on, and nothing answered. Waiting out the
     * full minute would be waiting for something that cannot arrive.
     */
    @Test
    fun `a peer on another network fails fast rather than waiting out the budget`() = runTest {
        val push = Script("push", Outcome.Success(Unit))

        val states = session(
            transfer = FakeTransferRepository(localAddresses = listOf(LOCAL_10)),
            push = push,
            pull = Script("pull", Outcome.Success(Unit)),
            probe = ScriptedProbe { ProbeResult.Unreachable },
        ).toList()

        val error = assertIs<SyncSessionState.Error>(states.last())
        assertIs<TransferFailure.PeerNotOnNetwork>(error.failure)
        assertEquals(0, push.calls, "nothing was ever dialled")
        assertTrue(testScheduler.currentTime < 15_000, "gave up in seconds, not the full minute; was ${testScheduler.currentTime}ms")
    }

    /**
     * The same shape with no prefix information. Unknown must never narrow: an empty local-address
     * list is an absence of evidence, not evidence of absence.
     */
    @Test
    fun `an unknown local network never triggers the fast failure`() = runTest {
        val states = session(
            transfer = FakeTransferRepository(localAddresses = emptyList()),
            push = Script("push", unreachable(), repeatLast = true),
            pull = Script("pull", Outcome.Success(Unit)),
            probe = ScriptedProbe { ProbeResult.Unreachable },
        ).toList()

        val error = assertIs<SyncSessionState.Error>(states.last())
        assertIs<TransferFailure.PeerSyncTimeout>(error.failure)
        assertTrue(testScheduler.currentTime >= 60_000, "the full budget was honoured; was ${testScheduler.currentTime}ms")
    }

    /** A zero prefix is k2k's "I do not know", and it must not narrow either. */
    @Test
    fun `an unknown prefix length never triggers the fast failure`() = runTest {
        val states = session(
            transfer = FakeTransferRepository(localAddresses = listOf(LOCAL_10.copy(prefixLength = 0))),
            push = Script("push", unreachable(), repeatLast = true),
            pull = Script("pull", Outcome.Success(Unit)),
            probe = ScriptedProbe { ProbeResult.Unreachable },
        ).toList()

        assertIs<TransferFailure.PeerSyncTimeout>(assertIs<SyncSessionState.Error>(states.last()).failure)
    }

    /**
     * A pairing awaiting re-verification has no TLS material by policy. Resolution has nothing to
     * work with, and the existing refusal is the accurate error - not a network complaint.
     */
    @Test
    fun `a pairing awaiting re-verification is never probed and keeps its own refusal`() = runTest {
        val device = PAIRED_DEVICE.copy(pairingSecurity = PairingSecurity.AwaitingConfirmation)
        val probe = ScriptedProbe { ProbeResult.Refused }
        val refusal = Outcome.Error("re-verify this pairing", TransferFailure.GeneralTransferFailure)

        val states = session(
            transfer = FakeTransferRepository(),
            trusted = FakeTrustedDevices(device),
            push = Script("push", refusal),
            pull = Script("pull", Outcome.Success(Unit)),
            device = device,
            probe = probe,
        ).toList()

        assertEquals(0, probe.totalCalls, "resolution has nothing to offer a pairing it cannot dial")
        val error = assertIs<SyncSessionState.Error>(states.last())
        assertEquals("re-verify this pairing", error.message, "push's own reason survives")
    }

    /**
     * #124: every stored address answered and refused. Nothing is left to probe and `refutedHosts`
     * only grows, so the old loop slept out the whole budget and then advised "tap Sync on the
     * other device" — advice that cannot help, since the peer answered. It is now terminal inside
     * the first tick, and [TransferFailure.PeerRefusedHandshake] says what actually happened.
     */
    @Test
    fun `every candidate refusing the handshake is terminal inside one tick`() = runTest {
        val device = PAIRED_DEVICE.copy(knownHosts = listOf(SECOND_HOST))
        val push = Script("push", Outcome.Success(Unit))
        val probe = ScriptedProbe { ProbeResult.NotPeer }

        val states = session(
            transfer = FakeTransferRepository(),
            trusted = FakeTrustedDevices(device),
            push = push,
            pull = Script("pull", Outcome.Success(Unit)),
            device = device,
            probe = probe,
        ).toList()

        val error = assertIs<SyncSessionState.Error>(states.last())
        assertEquals(TransferFailure.PeerRefusedHandshake(device.name, addressCount = 2), error.failure)
        assertEquals(
            friendlyMessage(TransferFailure.PeerRefusedHandshake(device.name, 2), ""),
            error.message,
            "the persisted detail must be the refusal, never the 'tap Sync on the peer' sentence",
        )
        assertEquals(2, probe.totalCalls, "each address is probed once and never again")
        assertEquals(0, push.calls, "a refused pin is an answer; nothing is dialled")
        assertEquals(0L, testScheduler.currentTime, "terminal inside the first tick, not after 60s")
    }

    /**
     * The other half of the same guard: "nothing answered yet" is not "everything refused". An
     * address that is merely unreachable stays a candidate, so the session must keep waiting for it.
     */
    @Test
    fun `an unreachable address is not reported as a refusal`() = runTest {
        val device = PAIRED_DEVICE.copy(knownHosts = listOf(SECOND_HOST))
        val probe = ScriptedProbe { host ->
            if (host == HOST) ProbeResult.NotPeer else ProbeResult.Unreachable
        }

        val states = session(
            transfer = FakeTransferRepository(),
            trusted = FakeTrustedDevices(device),
            push = Script("push", unreachable(), repeatLast = true),
            pull = Script("pull", Outcome.Success(Unit)),
            device = device,
            probe = probe,
        ).toList()

        val error = assertIs<SyncSessionState.Error>(states.last())
        assertIs<TransferFailure.PeerSyncTimeout>(error.failure)
        assertEquals(60_000L, testScheduler.currentTime, "one live candidate is still worth the budget")
    }

    /** #128: the banner counts down the budget this session actually has, not a hardcoded 60. */
    @Test
    fun `an off-network session counts down its own shorter budget`() = runTest {
        val states = session(
            transfer = FakeTransferRepository(localAddresses = listOf(LOCAL_10)),
            push = Script("push", unreachable(), repeatLast = true),
            pull = Script("pull", Outcome.Success(Unit)),
            probe = ScriptedProbe { ProbeResult.Unreachable },
        ).toList()

        assertEquals(
            listOf(10, 7, 4, 1, 0),
            states.filterIsInstance<SyncSessionState.AwaitingPeer>().map { it.remainingSeconds },
            "a 10s budget must not render as 60s remaining",
        )
    }

    /**
     * The off-network budget is shortened, not skipped. A peer can be routable without being on-link
     * - another VLAN, another interface - and a probe failing usually means "not in sync mode yet"
     * rather than "unreachable", so a peer that answers a few seconds in must still win.
     */
    @Test
    fun `a routed peer that answers late still syncs`() = runTest {
        val push = Script("push", Outcome.Success(Unit))
        var rounds = 0

        val states = session(
            transfer = FakeTransferRepository(localAddresses = listOf(LOCAL_10)),
            push = push,
            pull = Script("pull", Outcome.Success(Unit)),
            probe = ScriptedProbe {
                rounds++
                if (rounds > 2) ProbeResult.PeerConfirmed else ProbeResult.Unreachable
            },
        ).toList()

        assertIs<SyncSessionState.Success>(states.last())
        assertEquals(1, push.calls, "off-network is a shorter wait, not a refusal to try")
    }

    // endregion

    // region: harness

    private fun TestScope.session(
        transfer: FakeTransferRepository,
        trusted: TrustedDevicesRepository = FakeTrustedDevices(PAIRED_DEVICE),
        push: Script,
        pull: Script,
        device: TrustedDevice = PAIRED_DEVICE,
        probe: PeerProbe = AlwaysConfirms,
        artifact: String = SyncOps.PASSWORDS,
    ): Flow<SyncSessionState> = runSyncSession(
        device = device,
        artifact = artifact,
        trustedDevices = trusted,
        fingerprintService = FakeFingerprintService,
        transferRepository = transfer,
        peerProbe = probe,
        push = push::invoke,
        pull = pull::invoke,
        clock = SchedulerClock(testScheduler),
    )

    /** Answers per address; records what it was asked, so a test can pin what was *not* re-probed. */
    private class ScriptedProbe(private val answer: (host: String) -> ProbeResult) : PeerProbe {
        private val asked = mutableListOf<String>()

        val totalCalls: Int get() = asked.size

        fun callsFor(host: String): Int = asked.count { it == host }

        override suspend fun probe(device: TrustedDevice, host: String, timeoutMs: Long): ProbeResult {
            asked += host
            return answer(host)
        }
    }

    private object AlwaysConfirms : PeerProbe {
        override suspend fun probe(device: TrustedDevice, host: String, timeoutMs: Long) =
            ProbeResult.PeerConfirmed
    }

    private fun unreachable() =
        Outcome.Error("peer is down", TransferFailure.PeerUnreachable(HOST))

    private companion object {
        const val HOST = "192.168.1.42"
        const val SECOND_HOST = "192.168.1.77"

        /** A local address on a different network from [HOST], so nothing stored is plausible. */
        val LOCAL_10 = LocalAddress(
            address = "10.0.0.5",
            interfaceName = "en0",
            siteLocal = true,
            onDefaultRoute = true,
            prefixLength = 24,
        )
        val PAIRED_DEVICE = TrustedDevice(
            name = "laptop",
            fingerprint = "AA:BB:CC",
            lastHost = HOST,
        )

        /** A different device whose address can coincide with [PAIRED_DEVICE]'s via `updateHost`. */
        val SAME_HOST_DECOY = TrustedDevice(
            name = "spare laptop",
            fingerprint = "11:22:33",
            lastHost = HOST,
        )

        /** A second pairing for the same device left by an older store. */
        val SAME_FINGERPRINT_TWIN = PAIRED_DEVICE.copy(name = "office notebook", lastHost = SECOND_HOST)
    }

    // endregion
}

/**
 * Clock whose readings are the coroutine test scheduler's virtual time.
 *
 * Internal rather than file-private because `SyncOutcomeRecordingTest` needs it too: any test that
 * lets a session run to its deadline has to read time from the same virtual clock its `delay`s run
 * on, or the loop spins in real time until the harness times the test out.
 */
internal class SchedulerClock(private val scheduler: TestCoroutineScheduler) : Clock {
    override fun now(): Instant = Instant.fromEpochMilliseconds(scheduler.currentTime)
}

/**
 * Scripted push/pull outcomes.
 *
 * Running off the end of the script is an error by default, so a test can never silently absorb an
 * extra attempt the session was not supposed to make. Set [repeatLast] only where the session is
 * genuinely expected to retry an unbounded number of times (timeout / cancellation windows).
 *
 * [onCall] runs before the outcome is returned and receives the zero-based call index, which lets a
 * test mutate the world mid-attempt (flip a handshake flag) or make an attempt consume virtual time.
 */
private class Script(
    private val name: String,
    vararg outcomes: Outcome<Unit>,
    private val repeatLast: Boolean = false,
    private val onCall: suspend (call: Int) -> Unit = {},
) {
    private val scripted = outcomes.toList()

    var calls: Int = 0
        private set

    /** The record the session actually handed over on the most recent call. */
    var lastDevice: TrustedDevice? = null
        private set

    suspend fun invoke(device: TrustedDevice): Outcome<Unit> {
        lastDevice = device
        val index = calls
        if (index > scripted.lastIndex && !repeatLast) {
            throw AssertionError(
                "'$name' script exhausted: ${scripted.size} outcome(s) scripted, " +
                    "but call #${index + 1} was requested",
            )
        }
        calls++
        onCall(index)
        return scripted[index.coerceAtMost(scripted.lastIndex)]
    }
}

private class FakeTransferRepository(
    private val startFailure: Throwable? = null,
    /** What this device is attached to. Empty is the honest default and must never narrow anything. */
    private val localAddresses: List<LocalAddress> = emptyList(),
) : TransferRepository {
    var leasesTaken: Int = 0
        private set
    var leasesReleased: Int = 0
        private set

    private val leases = mutableListOf<FakeLease>()

    /** Still-held leases. Production's `epochs`; this must drain however a collection ended. */
    val live: List<SyncSessionLease> get() = leases.filterNot { it.released }

    val peersNamed: List<String?> get() = leases.map { it.peer }

    /** Redundancy-drop calls across every lease this fake has handed out. */
    val stagedVaultDrops: Int get() = leases.sumOf { it.drops }

    override suspend fun startTransferServer(artifact: String, peerFingerprint: String?): SyncSessionLease {
        leasesTaken++
        startFailure?.let { throw it }
        return FakeLease(artifact, peerFingerprint).also { leases += it }
    }

    fun completeHandshake(artifact: String = SyncOps.PASSWORDS, peerFingerprint: String? = null) {
        leases
            .filter { it.artifact == artifact && (peerFingerprint == null || it.peer == peerFingerprint) }
            .forEach { it.handshake.value = true }
    }

    private inner class FakeLease(val artifact: String, val peer: String?) : SyncSessionLease {
        val handshake = MutableStateFlow(false)
        var released = false
            private set
        var drops = 0
            private set

        override val peerHandshakeComplete: StateFlow<Boolean> get() = handshake

        override suspend fun dropRedundantStagedVault() {
            drops++
        }

        // Counts every call, not every first call: a double release must show up, not be absorbed.
        override suspend fun release() {
            released = true
            leasesReleased++
        }
    }

    override suspend fun isTransferServerRunning(): Boolean = leasesTaken > leasesReleased
    override suspend fun startPairingServer() = Unit
    override suspend fun stopPairingServer() = Unit
    override suspend fun getIpAddress(): String = "127.0.0.1"
    override suspend fun getLocalAddresses(): List<LocalAddress> = localAddresses
    override suspend fun executeReconcileAction(reconcileAction: ReconcileAction): Outcome<Unit> =
        Outcome.Success(Unit)

    override suspend fun hasStagedVault(): Boolean = false

}

/**
 * A trusted-device store that holds a real *list*.
 *
 * It used to hold a single device and answer [getByHost] with it for any address at all, which is
 * precisely what hid the bug this fake now has to be able to show: with one device standing in for
 * every host, a session that re-derived its device from an address could never be caught landing on
 * the wrong record, because there was only ever one record to land on. [getByHost] here mirrors
 * production's rule instead — one match or nothing, never a first match.
 */
private class FakeTrustedDevices(private val devices: List<TrustedDevice>) : TrustedDevicesRepository {
    constructor(device: TrustedDevice?) : this(listOfNotNull(device))
    constructor(vararg devices: TrustedDevice) : this(devices.toList())

    /** (name, host, timestampMs) of the last [updateLastSync] call, or null if never stamped. */
    var lastSyncStamp: Triple<String, String, Long>? = null
        private set

    override fun observeAll(): Flow<List<TrustedDevice>> = emptyFlow()
    override suspend fun getAll(): List<TrustedDevice> = devices
    override suspend fun add(device: TrustedDevice, expectedOwner: PairingOwner) = true
    override suspend fun remove(name: String) = Unit
    override suspend fun getByHost(host: String): TrustedDevice? =
        devices.filter { it.lastHost == host }.singleOrNull()
    override suspend fun updateLastSync(name: String, host: String, timestampMs: Long) {
        lastSyncStamp = Triple(name, host, timestampMs)
    }
    override suspend fun updateHost(name: String, host: String) = Unit
    override suspend fun updateAllowedOps(name: String, allowedOps: Set<String>) = Unit
    override suspend fun markSignedHybridPairingsForReverification() = Unit
}

/**
 * A [TrustedDevicesRepository] whose pairing can be flipped mid-test, for the `started`-reset
 * regression test above: the first collection of a session's Flow needs the host paired, and the
 * second needs it unpaired, on the exact same fake instance backing the exact same Flow.
 */
private class ToggleableTrustedDevices(private val device: TrustedDevice) : TrustedDevicesRepository {
    var paired: Boolean = true

    override fun observeAll(): Flow<List<TrustedDevice>> = emptyFlow()
    override suspend fun getAll(): List<TrustedDevice> = if (paired) listOf(device) else emptyList()
    override suspend fun add(device: TrustedDevice, expectedOwner: PairingOwner) = true
    override suspend fun remove(name: String) = Unit
    override suspend fun getByHost(host: String): TrustedDevice? = if (paired) device else null
    override suspend fun updateLastSync(name: String, host: String, timestampMs: Long) = Unit
    override suspend fun updateHost(name: String, host: String) = Unit
    override suspend fun updateAllowedOps(name: String, allowedOps: Set<String>) = Unit
    override suspend fun markSignedHybridPairingsForReverification() = Unit
}

/**
 * The session is documented as never touching the fingerprint service (mTLS SPKI pinning binds the
 * channel instead), so every member is a loud failure rather than a silent stub.
 */
private object FakeFingerprintService : FingerprintService {
    override fun digest(bytes: ByteArray): ByteArray = unused()
    override fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray = unused()
    override fun randomBytes(count: Int): ByteArray = unused()
    override fun fingerprintOf(publicKeyBytes: ByteArray): String = unused()
    override suspend fun getOwnFingerprint(): Outcome<String> = unused()
    override suspend fun fetchPeerFingerprint(host: String, port: Int): Outcome<String> = unused()
    override suspend fun getOwnDeviceIdentityBundle(): Outcome<DeviceIdentityBundle> = unused()
    override suspend fun fetchPeerDeviceIdentityBundle(host: String, port: Int): Outcome<DeviceIdentityBundle> =
        unused()

    override suspend fun pushDeviceIdentityBundle(
        bundle: DeviceIdentityBundle,
        host: String,
        port: Int,
        proofBase64Url: String?,
    ): Outcome<Unit> = unused()

    private fun unused(): Nothing =
        error("the sync session must not touch FingerprintService")
}
