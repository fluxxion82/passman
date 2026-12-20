package ai.passman.domain.settings

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.base.model.isSuccessful
import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.connectivity.model.PairingSecurity
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.service.PeerProbe
import ai.passman.domain.connectivity.service.ProbeResult
import ai.passman.domain.settings.model.sameSubnet
import ai.passman.domain.connectivity.repository.TrustedDevicesRepository
import ai.passman.domain.connectivity.service.FingerprintService
import ai.passman.domain.connectivity.verifyTrustedFingerprint
import ai.passman.domain.keystore.model.KeystoreEvent
import ai.passman.domain.keystore.persistence.KeystoreEventPersistence
import ai.passman.domain.password.model.PasswordEvent
import ai.passman.domain.password.persistence.PasswordEventPersistence
import ai.passman.domain.password.repository.PasswordRepository
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.domain.settings.exception.TransferFailure
import ai.passman.domain.settings.model.SyncLogEntry
import ai.passman.domain.settings.model.SyncSessionState
import ai.passman.domain.settings.repository.SyncSessionLease
import ai.passman.domain.settings.repository.TransferRepository
import kotlin.time.Clock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.onCompletion
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

class SyncPasswords(
    private val passwordRepository: PasswordRepository,
    private val transferRepository: TransferRepository,
    private val trustedDevices: TrustedDevicesRepository,
    private val fingerprintService: FingerprintService,
    private val passwordEventPersistence: PasswordEventPersistence,
    private val recordSyncOutcome: RecordSyncOutcome,
    private val peerProbe: PeerProbe,
    /**
     * Injectable only so wrapper-level tests can drive the session on the same virtual clock their
     * `delay`s run on. Production always uses the system clock.
     *
     * Without this the wrapper reads real time while `runTest` makes every `delay` instant, so the
     * 60s deadline never arrives in step with the retry loop and a test that exercises the timeout
     * spins for a full minute of wall time before the harness kills it.
     */
    internal val clock: Clock = Clock.System,
) {
    operator fun invoke(device: TrustedDevice): Flow<SyncSessionState> = runSyncSession(
        device = device,
        artifact = SyncOps.PASSWORDS,
        trustedDevices = trustedDevices,
        fingerprintService = fingerprintService,
        transferRepository = transferRepository,
        peerProbe = peerProbe,
        clock = clock,
        push = { paired -> passwordRepository.pushPasswordDatabase(paired) },
        pull = { paired -> passwordRepository.pullPasswordDatabase(paired) },
    ).recordingOutcomes(SyncOps.PASSWORDS, device, recordSyncOutcome) {
        passwordEventPersistence.update(PasswordEvent.Updated)
    }
}

class SyncPgpKeys(
    private val pgpRepository: ai.passman.domain.pgp.repository.PgpRepository,
    private val transferRepository: TransferRepository,
    private val trustedDevices: TrustedDevicesRepository,
    private val fingerprintService: FingerprintService,
    private val pgpEventPersistence: PgpEventPersistence,
    private val recordSyncOutcome: RecordSyncOutcome,
    private val peerProbe: PeerProbe,
    /**
     * Injectable only so wrapper-level tests can drive the session on the same virtual clock their
     * `delay`s run on. Production always uses the system clock.
     *
     * Without this the wrapper reads real time while `runTest` makes every `delay` instant, so the
     * 60s deadline never arrives in step with the retry loop and a test that exercises the timeout
     * spins for a full minute of wall time before the harness kills it.
     */
    internal val clock: Clock = Clock.System,
) {
    operator fun invoke(device: TrustedDevice): Flow<SyncSessionState> = runSyncSession(
        device = device,
        artifact = SyncOps.PGP,
        trustedDevices = trustedDevices,
        fingerprintService = fingerprintService,
        transferRepository = transferRepository,
        peerProbe = peerProbe,
        clock = clock,
        push = { paired -> pgpRepository.pushPgpKeys(paired) },
        pull = { paired -> pgpRepository.pullPgpKeys(paired) },
    ).recordingOutcomes(SyncOps.PGP, device, recordSyncOutcome) {
        pgpEventPersistence.update(PgpEvent.KeyModified)
    }
}

class SyncKeystores(
    private val keystoreRepository: ai.passman.domain.keystore.repository.KeystoreRepository,
    private val transferRepository: TransferRepository,
    private val trustedDevices: TrustedDevicesRepository,
    private val fingerprintService: FingerprintService,
    private val keystoreEventPersistence: KeystoreEventPersistence,
    private val recordSyncOutcome: RecordSyncOutcome,
    private val peerProbe: PeerProbe,
    /**
     * Injectable only so wrapper-level tests can drive the session on the same virtual clock their
     * `delay`s run on. Production always uses the system clock.
     *
     * Without this the wrapper reads real time while `runTest` makes every `delay` instant, so the
     * 60s deadline never arrives in step with the retry loop and a test that exercises the timeout
     * spins for a full minute of wall time before the harness kills it.
     */
    internal val clock: Clock = Clock.System,
) {
    operator fun invoke(device: TrustedDevice): Flow<SyncSessionState> = runSyncSession(
        device = device,
        artifact = SyncOps.KEYSTORE,
        trustedDevices = trustedDevices,
        fingerprintService = fingerprintService,
        transferRepository = transferRepository,
        peerProbe = peerProbe,
        clock = clock,
        push = { paired -> keystoreRepository.pushKeystores(paired) },
        pull = { paired -> keystoreRepository.pullKeystores(paired) },
    ).recordingOutcomes(SyncOps.KEYSTORE, device, recordSyncOutcome) {
        keystoreEventPersistence.update(KeystoreEvent.Updated)
    }
}

/**
 * Wraps [runSyncSession]'s flow with sync-log recording, shared by all three wrappers above.
 *
 * [device] rather than a bare host: the log row names a device, and resolving that name from an
 * address at recording time is the same first-match lookup that could name the wrong pairing
 * everywhere else on this path. The session already holds the record the user chose, so the row is
 * written from it directly.
 *
 * [onEach] alone is not the real shape of cancellation: it only fires on an *emission*, but a real
 * cancellation — `syncJob?.cancel()` on the collecting coroutine, the way every Home ViewModel
 * stops a sync — kills the collector without [runSyncSession] ever emitting a terminal
 * [SyncSessionState]. A user who cancels mid-`pull`, after `push` already landed their vault on
 * the peer, would otherwise get a log claiming the session never happened — the exact lie this
 * feature exists to prevent. [onCompletion] sees every ending [runSyncSession] can have,
 * cancellation included, so the real-cancellation record belongs there. It only writes one while
 * [terminalRecorded] is still false, so a cancellation landing after a terminal state was already
 * recorded (say, during [runSyncSession]'s post-success handshake hold) does not also file a
 * contradicting cancelled row on top of the success that already happened; on an ordinary
 * (non-cancelled) completion [cause] is null and nothing further is written at all.
 *
 * Both recordings run under [NonCancellable]: [onEach]'s, because otherwise a cancellation racing
 * between the terminal emission and the append could drop the append entirely — the same gap
 * [onCompletion] exists to close, just narrower — and [onCompletion]'s, because it runs exactly
 * while the collecting coroutine is already cancelled, and a suspend call made without
 * [NonCancellable] there would itself be cancelled before it ever reached the store.
 */
private fun Flow<SyncSessionState>.recordingOutcomes(
    artifact: String,
    device: TrustedDevice,
    recordSyncOutcome: RecordSyncOutcome,
    onSuccess: suspend () -> Unit,
): Flow<SyncSessionState> {
    var terminalRecorded = false
    // The address the session is actually working against, which is not `device.lastHost` once
    // resolution picks a different candidate. `SyncSessionState.Error` carries no host, so it cannot
    // be recovered at the terminal state and has to be tracked on the way past. Reset alongside
    // `terminalRecorded` for the same reason: a cold flow must behave identically on a second
    // collection.
    var loggedHost = device.lastHost
    return onStart {
        // Reset per collection, not per flow instance. Every caller builds a fresh flow by calling
        // the wrapper's invoke(host) again, so today this never differs — but a cold flow has to
        // behave the same on its second collection as its first, and without this the captured flag
        // would still read true from the previous run and silently skip the cancellation record.
        terminalRecorded = false
        loggedHost = device.lastHost
    }.onEach { state ->
        when (state) {
            is SyncSessionState.AwaitingPeer -> loggedHost = state.host
            is SyncSessionState.Syncing -> loggedHost = state.host
            is SyncSessionState.Success -> loggedHost = state.host
            SyncSessionState.Idle, is SyncSessionState.Error -> Unit
        }
        if (state is SyncSessionState.Success) {
            onSuccess()
        }
        if (state is SyncSessionState.Success || state is SyncSessionState.Error) {
            withContext(NonCancellable) {
                recordSyncOutcome.recordTerminalState(artifact, device, loggedHost, state)
            }
            terminalRecorded = true
        }
    }.onCompletion { cause ->
        if (cause is CancellationException && !terminalRecorded) {
            withContext(NonCancellable) {
                recordSyncOutcome(
                    RecordSyncOutcome.Params(
                        artifact = artifact,
                        host = loggedHost,
                        deviceName = device.name,
                        outcome = SyncLogEntry.OUTCOME_CANCELLED,
                    ),
                )
            }
        }
    }
}

/**
 * Records one session's terminal state to the sync activity log, called only for a terminal state
 * ([SyncSessionState.Success], [SyncSessionState.Error]) by [recordingOutcomes] above.
 *
 * Lives here rather than inside [runSyncSession] because recording is about the log row, not the
 * session: the wrapper knows the [device] record and the persistence to write, and the session
 * knows neither. ([runSyncSession] does now take the [artifact], to key its lease.) The non-terminal
 * branch below ([SyncSessionState.Idle], [SyncSessionState.AwaitingPeer],
 * [SyncSessionState.Syncing]) is dead in practice — [recordingOutcomes] never calls this function
 * for one — and stays only as an exhaustiveness backstop against a future [SyncSessionState] case
 * this `when` has not been taught about; a log that recorded every tick of a session would bury
 * the outcome the user actually wants under progress noise nobody asked to see later.
 *
 * [SyncSessionState.Error] with a [TransferFailure.SyncCancelled] cause is recorded as
 * [SyncLogEntry.OUTCOME_CANCELLED], not [SyncLogEntry.OUTCOME_FAILED] — the user stopping a sync
 * on purpose is a different outcome from the sync failing on its own, and the log should say so.
 * Nothing in production constructs [TransferFailure.SyncCancelled] today: real cancellation kills
 * the collecting coroutine before [runSyncSession] ever emits a [SyncSessionState.Error], which is
 * exactly what [recordingOutcomes]'s `onCompletion` handles instead. This mapping is kept for a
 * future in-band cancellation that reports itself as an [Outcome.Error], not because it currently
 * fires. [detail] is [friendlyMessage] applied to the same failure and message the live snackbar
 * showed, so a logged failure reads the same after the fact as it did at the time.
 */
private suspend fun RecordSyncOutcome.recordTerminalState(
    artifact: String,
    device: TrustedDevice,
    host: String,
    state: SyncSessionState,
) {
    when (state) {
        is SyncSessionState.Success -> invoke(
            RecordSyncOutcome.Params(
                artifact = artifact,
                host = host,
                deviceName = device.name,
                outcome = SyncLogEntry.OUTCOME_SUCCESS,
            ),
        )

        is SyncSessionState.Error -> invoke(
            RecordSyncOutcome.Params(
                artifact = artifact,
                host = host,
                deviceName = device.name,
                outcome = if (state.failure is TransferFailure.SyncCancelled) {
                    SyncLogEntry.OUTCOME_CANCELLED
                } else {
                    SyncLogEntry.OUTCOME_FAILED
                },
                detail = friendlyMessage(state.failure, state.message),
            ),
        )

        SyncSessionState.Idle,
        is SyncSessionState.AwaitingPeer,
        is SyncSessionState.Syncing,
        -> Unit
    }
}

private const val SYNC_TIMEOUT_SECONDS = 60

/**
 * How long one address gets to answer.
 *
 * Short on purpose: several candidates are tried inside a single 3s tick, and a probe that has not
 * answered in a second and a half is not going to inside this session's budget either.
 */
private const val PROBE_TIMEOUT_MS = 1_500L

/**
 * The budget when no stored address belongs to a network this device is on.
 *
 * Not zero. A peer can be routable without being on-link - another VLAN, another interface - and a
 * probe failing means "not in sync mode yet" far more often than "unreachable", so giving up on the
 * first round would reject a peer that used to sync. Ten seconds is enough for a routable one to
 * appear and short enough that the wrong-network case does not cost a minute.
 */
private const val IMPLAUSIBLE_TIMEOUT_SECONDS = 10

// Shared by both retry loops below (push and pull): a pull failing with PeerUnreachable gets the
// same cadence the push already had, out of the same 60s budget rather than a second one of its
// own - see runSyncSession's KDoc for why a second deadline is off the table.
private const val RETRY_INTERVAL_MS = 3_000L

/**
 * How long to sleep before the next retry, clamped to whatever remains of [deadlineMs].
 *
 * `delay(RETRY_INTERVAL_MS)` on its own is unconditional and the deadline is only re-tested at the
 * top of the retry loop, so an attempt that fails close to the deadline could otherwise sleep past
 * it - the session would overrun its advertised 60s window by up to [RETRY_INTERVAL_MS] before
 * timing out. Clamping here means the loop's elapsed-time reading can never exceed the deadline
 * either, which is what let the old `elapsed.coerceAtMost(SYNC_TIMEOUT_SECONDS)` cosmetic clamp at
 * the call site go away - there is nothing left for it to clamp.
 */
private fun retryDelayMs(clock: Clock, deadlineMs: Long): Long =
    (deadlineMs - clock.now().toEpochMilliseconds()).coerceIn(0, RETRY_INTERVAL_MS)

/** Whole seconds left of *this* session's budget, which is not always [SYNC_TIMEOUT_SECONDS]. */
private fun remainingSeconds(clock: Clock, deadlineMs: Long): Int =
    ((deadlineMs - clock.now().toEpochMilliseconds()) / 1_000L).toInt().coerceAtLeast(0)

/**
 * Drives a single bilateral Sync Mode session as a Flow. The caller cancels by cancelling the
 * collecting coroutine; a `finally` inside the builder then releases this collection's lease
 * however the flow ended - but only if this session actually took one (see step 2 below).
 *
 * Lifecycle:
 *  1. Verify [device] is still paired, by name. Missing record or duplicate pin -> emit Error and stop.
 *     No lease has been taken yet, so the `finally` must not release one either.
 *  2. Start receive server. [TransferRepository.startTransferServer] is refcounted and throws on a
 *     failed bind instead of swallowing it (see its KDoc); it returns this session's lease, keyed
 *     to [artifact] and to the peer's fingerprint. A thrown failure is caught here, reported as
 *     [SyncSessionState.Error], and never rethrown - this flow is collected in
 *     `viewModelScope.launch { }` with no catch downstream (`PasswordHomeViewModel.startSession`),
 *     so letting it propagate would kill the process rather than show an error. The failed call
 *     already rolled its own lease back internally before throwing, so there is no handle to
 *     release.
 *  3. Phase A: push to peer every 3s for up to 60s. Emit AwaitingPeer ticks for the countdown.
 *     A push is attempted at most once per session; the moment one succeeds, Phase A never runs
 *     again even if the pull that follows it has to retry (see Phase A/B below).
 *  4. Phase A/B: once a push has succeeded, pull from peer. A pull failing with
 *     [TransferFailure.PeerUnreachable] retries on the same 3s cadence and the same 60s budget as
 *     Phase A, silently (no new state - see the pull-retry branch below for why). Every other pull
 *     failure is terminal on the spot: a decrypt failure, an unpaired host or a refused handshake
 *     is an answer, not an absence, and retrying it would just repeat it until the deadline. A
 *     retried pull only ever calls `pull()` again, never `push()` - re-running the push would
 *     re-enter the peer's `processUploadedFile`, stage a second temp file and flip on a spurious
 *     conflict that sends the peer to its Reconcile screen for data that already arrived once.
 *  5. On success -> emit Success and stamp [device]'s last-synced time, by name.
 *  6. If the shared deadline runs out before success, the terminal message has to say which of two
 *     different things happened - see the timeout branch below.
 *  7. Phase B: hold the receive server open until this lease's own handshake completes, or until
 *     the 60s deadline, so the *slower* peer (who tapped Sync first or whose push attempts are
 *     arriving later) still has time to push to us and pull from us. Without this hold, the faster
 *     side's onCompletion stops the server within seconds and the slower side gets
 *     ConnectException for the rest of its window.
 *  8. finally: release the lease taken in step 2, if any (covers success, error, cancellation
 *     and timeout). The holder is per collection, so two concurrent collectors cannot share one.
 *
 * [device] is the whole record the user chose in the sync-target chooser, not just its address.
 * Nothing keeps two pairings from sharing a [TrustedDevice.lastHost]: `updateHost` repoints by
 * name with no collision check, and older builds could save one peer under two names, leaving two
 * records with the same host and the same fingerprint. Every consumer that used to re-derive the
 * device from the address (this session's last-sync stamp, the transport's SPKI pin, the sync log's
 * device name) was therefore a first-match lookup that could answer with a different record than
 * the one the user tapped. Carrying the record itself is what makes all of them agree.
 *
 * [clock] defaults to the system clock in production; tests inject a clock driven by the
 * coroutine test scheduler so the retry ticks, the elapsed counter and the 60s deadline all
 * agree with virtual time.
 */
internal fun runSyncSession(
    device: TrustedDevice,
    artifact: String,
    trustedDevices: TrustedDevicesRepository,
    fingerprintService: FingerprintService,
    transferRepository: TransferRepository,
    peerProbe: PeerProbe,
    push: suspend (TrustedDevice) -> Outcome<Unit>,
    pull: suspend (TrustedDevice) -> Outcome<Unit>,
    clock: Clock = Clock.System,
): Flow<SyncSessionState> = flow {
    // Collection-local: a cold Flow may be collected twice at once, and a holder owned by the
    // Flow instance lets the second collection overwrite - and orphan - the first's epoch.
    var lease: SyncSessionLease? = null
    try {
        emit(SyncSessionState.Idle)

        val verify = verifyTrustedFingerprint(device, trustedDevices, fingerprintService)
        if (!verify.isSuccessful()) {
            val err = verify as Outcome.Error
            emit(SyncSessionState.Error(err.cause, err.message))
            return@flow
        }
        // The stored record, not the one the chooser handed us. Everything downstream dispatches on
        // `pairingSecurity` and pins `fingerprint`, and both can have moved on since the dialog was
        // populated - a pairing marked for re-verification in between must refuse this session, not
        // run it on the copy that predates the mark.
        val paired = (verify as Outcome.Success<TrustedDevice>).value
        val otherNames = trustedDevices.getAll()
            .filter { it.name != paired.name && it.hasSameKeyAs(paired.fingerprint) }
            .map { it.name }
        if (otherNames.isNotEmpty()) {
            val failure = TransferFailure.DuplicatePairing(paired.name, otherNames)
            emit(SyncSessionState.Error(failure, friendlyMessage(failure, "")))
            return@flow
        }

        // The address comes off the *stored* record too, never the chooser's copy. Taking it from
        // the copy meant a host the user edited while the dialog sat open was ignored for the
        // stamp - and since updateLastSync writes lastHost back, a successful sync then silently
        // reverted their edit. Every state this flow emits, every retry and the final stamp now
        // name the same address as the pin the transport uses.
        // Every address this pairing has ever answered on, best guess first. `lastHost` leads
        // because it is either the last address that worked or one the user typed deliberately.
        val candidates = (listOf(paired.lastHost) + paired.knownHosts)
            .filter { it.isNotBlank() }
            .distinct()
        val host = candidates.firstOrNull() ?: paired.lastHost

        // Whether any stored address even belongs to a network this device is attached to. Not a
        // reachability proof - IP routes between subnets, so a peer on another VLAN is perfectly
        // reachable - which is why a false answer only shortens the wait and never refuses to try.
        //
        // "No evidence" is not "no". An empty address list, or a prefix of 0, means the platform did
        // not tell us; narrowing on that would invent a failure. Only a positive answer counts.
        val localAddresses = runCatching { transferRepository.getLocalAddresses() }
            .onFailure { if (it is CancellationException) throw it }
            .getOrDefault(emptyList())
        val canJudgeNetwork = localAddresses.any { it.prefixLength in 1..32 }
        val anyPlausible = candidates.any { candidate ->
            localAddresses.any { sameSubnet(candidate, it.address, it.prefixLength) }
        }

        // A pairing awaiting re-verification has no TLS material by policy, so no address can be
        // probed and every probe would answer Refused. Push's own refusal is the accurate error;
        // resolution would only replace it with a complaint about the network.
        val resolves = paired.pairingSecurity != PairingSecurity.AwaitingConfirmation
        // Only a positive finding counts: we could judge the local network at all, and not one
        // stored address belongs to it. An empty address list or a zero prefix is the platform
        // declining to answer, and narrowing on that would invent a failure.
        val offNetwork = canJudgeNetwork && !anyPlausible

        try {
            lease = transferRepository.startTransferServer(artifact, paired.fingerprint)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // Never let a bind failure propagate: this flow is collected with no catch downstream, so
            // an uncaught exception here would kill the process rather than show the user an error.
            emit(
                SyncSessionState.Error(
                    TransferFailure.GeneralTransferFailure,
                    e.message ?: "Failed to start the receive server",
                ),
            )
            return@flow
        }
        val startMs = clock.now().toEpochMilliseconds()
        // Shortened, never skipped, when every stored address belongs to a network this device is
        // not on. A probe failing does not mean the peer is unreachable - it usually means its owner
        // has not tapped Sync yet - so failing after a single round would reject a peer that is
        // merely routed rather than on-link, which used to work. Ten seconds still gives a routable
        // peer a chance to come up while sparing the user fifty seconds of waiting for one that
        // demonstrably cannot be there.
        val budgetMs = if (offNetwork) IMPLAUSIBLE_TIMEOUT_SECONDS * 1_000L else SYNC_TIMEOUT_SECONDS * 1_000L
        val deadlineMs = startMs + budgetMs
        emit(SyncSessionState.AwaitingPeer(host, (budgetMs / 1_000L).toInt()))
        var lastError: Outcome.Error? = null
        var pushSucceeded = false
        var sessionSucceeded = false
        // Null until an address answers. Once set the session stays on it: re-resolving after a
        // successful push could switch hosts mid-session and deliver the vault twice.
        var resolved: String? = if (resolves) null else host
        // Addresses that answered and proved they are not this peer. An answer, not an absence.
        val refutedHosts = mutableSetOf<String>()
        var announcedResolved = false

        // One shared 60s budget covers both the push retries below and the pull retries that follow a
        // successful push. A second, pull-only deadline would let a session run up to 120s end to end.
        while (!sessionSucceeded && clock.now().toEpochMilliseconds() < deadlineMs) {
            if (resolved == null) {
                val live = candidates.filterNot { it in refutedHosts }
                var refusedOutright = false
                for (candidate in live) {
                    // Clamped to what is left, so a round of candidates near the end cannot run the
                    // session past the deadline it advertised.
                    val remaining = deadlineMs - clock.now().toEpochMilliseconds()
                    if (remaining <= 0) break
                    when (peerProbe.probe(paired, candidate, minOf(PROBE_TIMEOUT_MS, remaining))) {
                        // Both mean the pin matched, which is the only thing a probe can prove.
                        ProbeResult.PeerConfirmed, ProbeResult.PeerPresentNoKey -> {
                            resolved = candidate
                            break
                        }
                        // Never retried: something is there and it is provably not this device.
                        ProbeResult.NotPeer -> refutedHosts += candidate
                        // Keep it; the peer may simply not have tapped Sync yet.
                        ProbeResult.Unreachable -> Unit
                        // No TLS material at all, so no address will do better. Fall back to the
                        // stored host and let push report the real reason.
                        ProbeResult.Refused -> {
                            refusedOutright = true
                            break
                        }
                    }
                }
                if (refusedOutright) resolved = host
                // On `candidates`: a device with no stored address probes nothing, so refuses nothing.
                if (resolved == null && candidates.isNotEmpty() && refutedHosts.containsAll(candidates)) {
                    val refused = TransferFailure.PeerRefusedHandshake(paired.name, candidates.size)
                    emit(SyncSessionState.Error(refused, friendlyMessage(refused, "")))
                    return@flow
                }
            }
            if (resolved == null) {
                delay(retryDelayMs(clock, deadlineMs))
                emit(SyncSessionState.AwaitingPeer(host, remainingSeconds(clock, deadlineMs)))
                continue
            }
            // The record the user chose, pointed at the address that actually answered. Identity
            // downstream is name and fingerprint, both untouched; only the dial target moves.
            val target = paired.copy(lastHost = resolved)
            if (!announcedResolved && resolved != host) {
                announcedResolved = true
                // Only when resolution actually moved off the address the session started from, so
                // the ordinary case emits exactly the states it always did.
                //
                // Emitted *before* the first dial. The sync log takes its host from the states this
                // flow emits, so a push that fails or is cancelled before anything else is emitted
                // would otherwise be filed against the stored address rather than the one tried. It
                // is also the honest thing to show: the screen is about to talk to a different
                // address than the one it has been naming.
                emit(SyncSessionState.AwaitingPeer(resolved, remainingSeconds(clock, deadlineMs)))
            }
            if (!pushSucceeded) {
                when (val attempt = push(target)) {
                    is Outcome.Success -> {
                        pushSucceeded = true
                        emit(SyncSessionState.Syncing(resolved))
                        // Falls through to the pull attempt below within the same iteration.
                    }
                    is Outcome.Error -> {
                        lastError = attempt
                        if (attempt.cause is TransferFailure.PeerUnreachable) {
                            delay(retryDelayMs(clock, deadlineMs))
                            emit(SyncSessionState.AwaitingPeer(resolved, remainingSeconds(clock, deadlineMs)))
                            continue
                        } else {
                            // Non-retryable (FingerprintMismatch, PublicKeyFetchFailure, etc.)
                            emit(SyncSessionState.Error(attempt.cause, attempt.message))
                            return@flow
                        }
                    }
                }
            }

            // pushSucceeded is true here, either from this iteration or a previous pull retry.
            when (val pullAttempt = pull(target)) {
                is Outcome.Success -> {
                    emit(SyncSessionState.Success(resolved))
                    // The chooser sorts by lastSyncedAt; stamping here is what keeps its
                    // top row and the fast path pointing at the device that actually works.
                    //
                    // Stamped by the name of the record this session was *given*, with no lookup in
                    // between. Re-deriving the device from `host` here used to be a first match on
                    // an address that two pairings can legitimately share, so the "Just now" could
                    // land on a device the user never tapped while the one they did tap kept
                    // reading "Never synced" — and the chooser would then sort the wrong row first.
                    trustedDevices.updateLastSync(paired.name, resolved, clock.now().toEpochMilliseconds())
                    sessionSucceeded = true
                }
                is Outcome.Error -> {
                    lastError = pullAttempt
                    if (pullAttempt.cause is TransferFailure.PeerUnreachable) {
                        // Retried silently: no new state is emitted here. The last state on screen is
                        // still Syncing, which is still an accurate description of what is happening -
                        // re-emitting AwaitingPeer (the "waiting to even start" state) would visibly
                        // regress the UI backwards after it already showed Syncing. Loop back to retry
                        // the pull only; the guard above ensures push() is never called again.
                        delay(retryDelayMs(clock, deadlineMs))
                    } else {
                        // A decrypt failure, an unpaired host or a refused handshake is an answer, not
                        // an absence - terminal on the spot, exactly like a non-retryable push error.
                        emit(SyncSessionState.Error(pullAttempt.cause, pullAttempt.message))
                        return@flow
                    }
                }
            }
        }

        if (!sessionSucceeded) {
            // The timeout has to tell the truth about which of two different things happened - both
            // exhaust the same retry loop above, but they are not the same claim. A non-retryable
            // failure on either side already returned above, so by construction the only way to reach
            // here is that every attempt that ran out the clock was PeerUnreachable.
            val error = if (offNetwork && !pushSucceeded) {
                // Nothing stored could be on this network and nothing turned up on it either. "Tap
                // Sync on the peer" would be the wrong advice: the two devices are not on the same
                // network to begin with.
                SyncSessionState.Error(
                    failure = TransferFailure.PeerNotOnNetwork(paired.name),
                    message = friendlyMessage(TransferFailure.PeerNotOnNetwork(paired.name), ""),
                )
            } else if (!pushSucceeded) {
                // Every push attempt failed as PeerUnreachable: we never landed a single byte on the
                // peer. "Did not enter sync mode" is the honest read of this case.
                SyncSessionState.Error(
                    failure = TransferFailure.PeerSyncTimeout(host, reachedPeer = false),
                    message = lastError?.message ?: "Peer did not enter sync mode within ${SYNC_TIMEOUT_SECONDS}s",
                )
            } else {
                // The push succeeded - proof the peer's server was up and our vault may already be
                // sitting on it - and it was the pull retries that ran out the clock. Reporting this
                // as "did not enter sync mode" would be false, and that false sentence is exactly what
                // the sync activity log would persist as detail. reachedPeer=true is what lets
                // friendlyMessage (and RecordSyncOutcome, which calls it) tell the two cases apart.
                SyncSessionState.Error(
                    failure = TransferFailure.PeerSyncTimeout(host, reachedPeer = true),
                    message = peerReachedTimeoutMessage(host),
                )
            }
            emit(error)
            return@flow
        }

        val remainingMs = deadlineMs - clock.now().toEpochMilliseconds()
        val held = lease
        if (remainingMs > 0 && held != null) {
            val handshaked = withTimeoutOrNull(remainingMs) {
                held.peerHandshakeComplete.first { it }
            }
            // Never on a timeout: completing IS the attribution the drop rests on.
            if (handshaked == true) withContext(NonCancellable) { held.dropRedundantStagedVault() }
        }
    } finally {
        lease?.release()
    }
}
