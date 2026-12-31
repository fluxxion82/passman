package ai.passman.platform.repository

import ai.passman.crypto.CryptoKey
import ai.passman.crypto.JvmCryptoService
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.domain.base.CoroutineScopeFacade
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.PairingOwner
import ai.passman.domain.connectivity.model.SyncOps
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.repository.TrustedDevicesRepository
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.keystore.model.KeystoreEvent
import ai.passman.domain.keystore.persistence.KeystoreEventPersistence
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.password.model.PasswordEvent
import ai.passman.domain.password.persistence.PasswordEventPersistence
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.domain.settings.model.LocalAddress
import ai.passman.domain.settings.model.TransferEvent
import ai.passman.domain.settings.persistence.TransferEventPersistence
import ai.passman.domain.settings.repository.SyncSessionLease
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.crypto.JvmSha256Service
import ai.passman.platform.network.IpAddressProvider
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.transfer.ArtifactSyncClient
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.platform.transfer.SyncArtifact
import ai.passman.repo.Platform
import ai.passman.repo.crypto.HybridKeyManager
import ai.passman.repo.crypto.MlDsaKeyManager
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY_HANDLE
import ai.passman.repo.di.PUBLIC_ENCRYPTION_KEY
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import ai.passman.repo.tls.SyncTlsProvider
import io.ktor.server.response.ApplicationSendPipeline
import io.netty.channel.ChannelHandler
import io.netty.channel.ChannelHandlerContext
import io.netty.channel.ChannelOutboundHandlerAdapter
import io.netty.channel.ChannelPromise
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.Files
import java.security.Key
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import kotlin.coroutines.CoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.dsl.module
import org.koin.mp.KoinPlatform

// Two real devices on the loopback: real identities, real vaults, real mutual TLS, real
// envelopes. #12 needs two leases on one running server and a peer that really pushes and pulls.
class SyncSessionLeaseTest {

    private lateinit var alice: Peer
    private lateinit var bob: Peer
    private val leases = CopyOnWriteArrayList<SyncSessionLease>()

    @BeforeTest
    fun setUp() {
        // One scope definition, two identities: the scope id carries the device.
        startKoin {
            modules(
                module {
                    scope(named("sessionScope")) {
                        scoped<Key>(named(PRIVATE_DECRYPTION_KEY)) { rsaFor(id).private }
                        scoped<Key>(named(PUBLIC_ENCRYPTION_KEY)) { rsaFor(id).public }
                        scoped(named(PRIVATE_DECRYPTION_KEY_HANDLE)) { CryptoKey(rsaFor(id).private) }
                        scoped(named(VAULT_SESSION_HANDLE)) { VaultSession() }
                    }
                },
            )
        }
        alice = Peer(ALICE, aliceRsa, bobRsa)
        bob = Peer(BOB, bobRsa, aliceRsa)
    }

    @AfterTest
    fun tearDown() {
        runBlocking { leases.forEach { runCatching { it.release() } } }
        leases.clear()
        stopKoin()
        alice.root.deleteRecursively()
        bob.root.deleteRecursively()
    }

    // The reported bug end to end: only the passwords lease may see Alice's handshake, the PGP
    // lease must keep the shared server up, and the port must come back with the last release.
    @Test
    fun aCompletedPasswordsHandshakeReleasesOnlyThePasswordsLease() = runBlocking {
        val passwords = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)
        val pgp = bob.lease(SyncOps.PGP, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, VAULT_A, bob))
        val pulled = alice.pull(SyncArtifact.Passwords, bob)

        assertIs<Outcome.Success<ByteArray>>(pulled)
        assertContentEquals(VAULT_B, pulled.value, "the pull must carry Bob's real vault")
        assertTrue(passwords.peerHandshakeComplete.value, "Alice pushed and pulled passwords")
        assertFalse(pgp.peerHandshakeComplete.value, "a PGP session must not inherit it")

        // The join path: a session that takes its lease while the server is already up starts with
        // its own handshake, never the one this server has already seen.
        val joining = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)
        assertFalse(joining.peerHandshakeComplete.value, "a joining session inherits nothing")

        passwords.release()
        joining.release()
        Socket("127.0.0.1", bob.port).use {
            assertTrue(it.isConnected, "the PGP lease still needs this server")
        }

        pgp.release()
        assertTrue(awaitPortFree(bob.port), "the last release must free the port")
    }

    /**
     * The last pull of a bilateral session is the request that completes the peer's handshake, so the
     * receiving device stops its server while that pull's response is still on its way out. A stop
     * that drops it fails the slower device's sync with "unexpected end of stream" after its own push
     * already landed - the CI failure of RepairedPeerSyncTest. Here the response leaves Bob's handler
     * 200ms before it reaches the socket, as on a busy device, and Bob releases the moment Alice's
     * handshake completes, as runSyncSession's Phase B does.
     */
    @Test
    fun releasingOnTheCompletingPullStillDeliversThatPull() = runBlocking {
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)
        bob.responseDelayMs = 200
        val phaseB = CoroutineScope(Dispatchers.Default).launch {
            lease.peerHandshakeComplete.first { it }
            lease.release()
        }

        val pushed = alice.push(SyncArtifact.Passwords, VAULT_A, bob)
        assertIs<Outcome.Success<Unit>>(pushed, "push: $pushed")
        val pulled = alice.pull(SyncArtifact.Passwords, bob)
        phaseB.join()

        assertIs<Outcome.Success<ByteArray>>(pulled, "the pull that completed the handshake: $pulled")
        assertContentEquals(VAULT_B, pulled.value, "the pull must carry Bob's real vault")
        assertTrue(awaitPortFree(bob.port), "the release must still stop the server")
    }

    /**
     * The same race one step later. Here Ktor has already handed the response to Netty, and its bytes
     * sit 200ms in front of the socket, as on a device whose network is slow to drain. Counting calls
     * until their handler returns does not cover that stretch: the stop must wait for the write itself.
     */
    @Test
    fun releasingOnTheCompletingPullWaitsForItsBytesToReachTheSocket() = runBlocking {
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)
        val phaseB = CoroutineScope(Dispatchers.Default).launch {
            lease.peerHandshakeComplete.first { it }
            lease.release()
        }

        val pushed = alice.push(SyncArtifact.Passwords, VAULT_A, bob)
        assertIs<Outcome.Success<Unit>>(pushed, "push: $pushed")
        // Only the response that completed the handshake: the TLS handshake of the pull and
        // everything before it go out at once.
        bob.flushDelayMs = { if (lease.peerHandshakeComplete.value) 200 else 0 }
        val pulled = alice.pull(SyncArtifact.Passwords, bob)
        phaseB.join()

        assertIs<Outcome.Success<ByteArray>>(pulled, "the pull that completed the handshake: $pulled")
        assertContentEquals(VAULT_B, pulled.value, "the pull must carry Bob's real vault")
        assertTrue(awaitPortFree(bob.port), "the release must still stop the server")
    }

    /**
     * The wait for unwritten bytes is bounded like the wait for calls: a peer that stops reading
     * must not hold the port. Bob's final response never reaches the socket here, and the release
     * still frees the port, after the bound rather than never.
     */
    @Test
    fun aResponseThatNeverReachesTheSocketCannotHoldThePort() = runBlocking {
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)
        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, VAULT_A, bob))
        bob.flushDelayMs = { if (lease.peerHandshakeComplete.value) 60_000 else 0 }
        val stalledPull = CoroutineScope(Dispatchers.Default).launch {
            alice.pull(SyncArtifact.Passwords, bob)
        }
        withTimeout(10_000) { lease.peerHandshakeComplete.first { it } }

        val started = System.nanoTime()
        lease.release()
        val port = bob.port
        assertTrue(awaitPortFree(port, timeoutMs = 10_000), "a stalled write must not hold the port")
        val tookMs = (System.nanoTime() - started) / 1_000_000
        assertTrue(tookMs < 10_000, "release took ${tookMs}ms")
        withTimeout(10_000) { stalledPull.join() }
    }

    /** The other half of a bilateral session: both devices hold a lease and both complete. */
    @Test
    fun bothDevicesCompleteTheirOwnLeaseInOneBilateralSession() = runBlocking {
        val onAlice = alice.lease(SyncOps.PASSWORDS, bob.fingerprint)
        val onBob = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, VAULT_A, bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))
        assertIs<Outcome.Success<Unit>>(bob.push(SyncArtifact.Passwords, VAULT_B, alice))
        assertIs<Outcome.Success<ByteArray>>(bob.pull(SyncArtifact.Passwords, alice))

        assertTrue(onAlice.peerHandshakeComplete.value)
        assertTrue(onBob.peerHandshakeComplete.value)
    }

    // A lease naming no peer is credited by nothing: an early release is the one failure that
    // stops a live server, and only SyncOps.RECEIVE - which no route matches - takes one.
    @Test
    fun aLeaseWithNoNamedPeerIsNeverCompleted() = runBlocking {
        val unnamed = bob.lease(SyncOps.PASSWORDS, peerFingerprint = "")

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, VAULT_A, bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))

        assertFalse(
            unnamed.peerHandshakeComplete.value,
            "a paired sender must not complete a lease that named nobody",
        )
    }

    // Alice is the only peer either device has, so this lease names a pin no traffic can carry.
    @Test
    fun trafficFromAnotherPeerDoesNotCompleteThisLease() = runBlocking {
        val elsewhere = bob.lease(SyncOps.PASSWORDS, peerFingerprint = STRANGER_FINGERPRINT)

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, VAULT_A, bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))

        assertFalse(elsewhere.peerHandshakeComplete.value, "another peer's handshake is not ours")
    }

    /** PGP travels the same server: its route is registered under the same constant the client dials. */
    @Test
    fun thePgpRouteCreditsThePgpLeaseAndNotThePasswordsOne() = runBlocking {
        val pgp = bob.lease(SyncOps.PGP, alice.fingerprint)
        val passwords = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.PgpKeys, alice.pgpBundle(), bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.PgpKeys, bob))

        assertTrue(pgp.peerHandshakeComplete.value)
        assertFalse(passwords.peerHandshakeComplete.value)
    }

    // Registered routes, authorizable ops and dialled kinds are one set of names — read off the
    // handler maps the server is built from, so a dropped route fails here, not at a peer's sync.
    @Test
    fun theRegisteredRoutesAreExactlyTheArtifactsADeviceCanBeAuthorizedFor() {
        assertEquals(SyncOps.ALL, bob.syncPullRoutes(), "every authorizable op needs a pull route")
        assertEquals(
            SyncOps.ALL,
            bob.uploadRoutes() + SyncArtifact.Passwords.kind,
            "passwords ride k2k's default upload route; the other two need one of their own",
        )
        assertEquals(
            bob.syncPullRoutes(),
            setOf(SyncArtifact.Passwords.kind, SyncArtifact.PgpKeys.kind, SyncArtifact.Keystore.kind),
            "and the client dials exactly those",
        )
    }

    /** The keystore route end to end, with its own exclusions applied on both sides. */
    @Test
    fun theKeystoreRouteCreditsTheKeystoreLeaseAndNotThePasswordsOne() = runBlocking {
        val keystore = bob.lease(SyncOps.KEYSTORE, alice.fingerprint)
        val passwords = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Keystore, alice.keystoreBundle(), bob))
        val pulled = alice.pull(SyncArtifact.Keystore, bob)

        assertIs<Outcome.Success<ByteArray>>(pulled)
        assertTrue(pulled.value.isNotEmpty(), "the pull must carry Bob's keystore bundle")
        assertTrue(keystore.peerHandshakeComplete.value)
        assertFalse(passwords.peerHandshakeComplete.value, "a passwords session must not inherit it")
    }

    // region #125 - the reconcile prompt after an ordinary bilateral sync

    /**
     * The item itself. Alice's push stages her vault on Bob, Bob's live vault already carries every
     * row in it, and the completed handshake is what says the staged copy was this session's own.
     *
     * The ordinals differ on purpose: `id` is a display ordinal reassigned by every read and merge,
     * so a predicate that looked at it would answer "not redundant" for every vault ever synced.
     */
    @Test
    fun aStagedVaultTheLiveVaultAlreadyCarriesIsDroppedAfterTheHandshake() = runBlocking {
        val tied = entry("tied", id = "3")
        bob.installVault(listOf(entry("shared", id = "1"), entry("bob-only", id = "2"), tied))
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        val staged = listOf(entry("shared", id = "7"), tied.copy(password = "other"))
        assertIs<Outcome.Success<Unit>>(
            alice.push(SyncArtifact.Passwords, entriesJson(staged), bob),
        )
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))
        assertTrue(bob.hasStagedVault(), "the push raised a conflict and staged")
        assertTrue(lease.peerHandshakeComplete.value)

        lease.dropRedundantStagedVault()

        assertFalse(bob.hasStagedVault(), "nothing in it was new, so there is nothing to reconcile")
        assertFalse(bob.stagedSlot.exists())
    }

    @Test
    fun aStagedEditBetweenTwoLiveTwinsSurvivesTheHandshake() = checkStagedTwin("edited", 5)

    @Test
    fun aStagedEditOlderThanBothLiveTwinsStillNeedsAMatchingRow() = checkStagedTwin("older", 1)

    @Test
    fun matchingTheFirstTwinCannotDiscardAnEditThatWouldReplaceTheLastTwin() = checkStagedTwin("first", 9)

    private fun checkStagedTwin(password: String, date: Long) = runBlocking {
        val a = entry("shared", "1", dateCreated = 9).copy(createdAt = 1, password = "first")
        val b = a.copy(id = "2", password = "second", dateCreated = 2)
        bob.installVault(listOf(a, b))
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)
        val edit = a.copy(password = password, dateCreated = date)
        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, entriesJson(listOf(edit)), bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))
        val bytes = bob.stagedSlot.readBytes()

        lease.dropRedundantStagedVault()

        assertTrue(bob.hasStagedVault())
        assertContentEquals(bytes, bob.stagedSlot.readBytes())
    }

    /** One row the live vault lacks is the whole reason the prompt exists. Never dropped. */
    @Test
    fun aStagedVaultCarryingSomethingNewSurvivesTheDrop() = runBlocking {
        bob.installVault(listOf(entry("shared", id = "1")))
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        val staged = listOf(entry("shared", id = "1"), entry("alice-only", id = "2"))
        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, entriesJson(staged), bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))
        val bytes = bob.stagedSlot.readBytes()

        lease.dropRedundantStagedVault()

        assertTrue(bob.hasStagedVault(), "a row only the peer has must still reach the user")
        assertContentEquals(bytes, bob.stagedSlot.readBytes(), "and untouched, under the same name")
    }

    /**
     * The proving test. Alice's push is staged under this lease's epoch; a *different* peer's push
     * then replaces the slot before the handshake completes. The drop must recognise that the bytes
     * in the slot are not the ones it was told about and put them back — deleting by name here would
     * destroy a payload whose sender was already answered 200.
     */
    @Test
    fun aLaterPushInTheSlotIsRestoredRatherThanDropped() = runBlocking {
        val live = listOf(entry("shared", id = "1"), entry("bob-only", id = "2"))
        bob.installVault(live)
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(
            alice.push(SyncArtifact.Passwords, entriesJson(listOf(entry("shared", id = "1"))), bob),
        )
        // Subsumed content from a peer this session never named: only the identity of the bytes
        // stops it being deleted, which is exactly what this pins.
        val fromSomebodyElse = bob.sealed(entriesJson(live))
        bob.stagedSlot.writeBytes(fromSomebodyElse)
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))
        assertTrue(lease.peerHandshakeComplete.value)

        lease.dropRedundantStagedVault()

        assertContentEquals(fromSomebodyElse, bob.stagedSlot.readBytes(), "another peer's bytes survive")
        assertTrue(bob.hasStagedVault(), "and are still reconcilable")
    }

    /**
     * An empty staged vault is vacuously subsumed by anything, and Overwrite would take its rows
     * verbatim — so content alone can never authorise this delete. Attribution is what does, and an
     * empty file this session's peer did not leave has none.
     */
    @Test
    fun anUnattributedEmptyStagedVaultIsNeverDropped() = runBlocking {
        bob.installVault(listOf(entry("shared", id = "1")))
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(
            alice.push(SyncArtifact.Passwords, entriesJson(listOf(entry("shared", id = "1"))), bob),
        )
        val planted = bob.sealed(entriesJson(emptyList()))
        bob.stagedSlot.writeBytes(planted)
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))

        lease.dropRedundantStagedVault()

        assertContentEquals(planted, bob.stagedSlot.readBytes(), "an unattributed empty is not ours to delete")
    }

    /**
     * The unilateral half, which is the whole reason an *attributed* empty may be dropped at all.
     * The Transfer screen's own hold is `SyncOps.RECEIVE` and names no peer, so nothing can credit
     * it and nothing calls the drop for it: a one-way push of an empty vault still reaches the user.
     */
    @Test
    fun theTransferScreensOwnEmptyPushStillReachesTheReconcilePrompt() = runBlocking {
        bob.installVault(listOf(entry("shared", id = "1")))
        // Exactly the lease HoldReceiveServer takes.
        val hold = bob.lease(SyncOps.RECEIVE, peerFingerprint = "")

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, entriesJson(emptyList()), bob))
        val planted = bob.stagedSlot.readBytes()
        assertFalse(hold.peerHandshakeComplete.value, "a peerless receive hold is credited by nothing")

        hold.dropRedundantStagedVault()

        assertTrue(bob.hasStagedVault(), "a one-way empty push is exactly the one the user must be asked about")
        assertContentEquals(planted, bob.stagedSlot.readBytes())
    }

    /** A fresh device pairs holding nothing: its push is empty, attributed, and pure noise. */
    @Test
    fun anEmptyStagedVaultFromThisSessionsOwnPeerIsDropped() = runBlocking {
        bob.installVault(listOf(entry("shared", id = "1")))
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, entriesJson(emptyList()), bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))

        lease.dropRedundantStagedVault()

        assertFalse(bob.hasStagedVault(), "an attributed empty push has nothing for the user to decide")
    }

    /**
     * The stat window, which is what decides whose bytes the record describes.
     *
     * `processUploadedFile` publishes a push into the shared slot by rename and then suspends — the
     * user lookup and the live-vault read — before recording what it staged. A *second* peer's push
     * renaming into that slot during the window was stat'd as if it were this sender's, so a record
     * carrying Alice's attribution described somebody else's bytes; the completed handshake then
     * deleted them, after k2k had already answered their sender 200.
     */
    @Test
    fun aSecondPeersPushIsNotRecordedUnderTheFirstSendersAttribution() = runBlocking {
        val live = listOf(entry("shared", id = "1"), entry("bob-only", id = "2"))
        bob.installVault(live)
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        // Subsumed by Bob's live vault, so content alone would authorise deleting it: only the
        // identity of the bytes the record was taken from can save it.
        val fromSomebodyElse = bob.sealed(entriesJson(live))
        bob.interceptNextVaultRead { bob.stagedSlot.writeBytes(fromSomebodyElse) }

        // Alice's own push carries a row Bob lacks, so nothing this session staged is redundant.
        assertIs<Outcome.Success<Unit>>(
            alice.push(SyncArtifact.Passwords, entriesJson(listOf(entry("alice-only", id = "3"))), bob),
        )
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))
        assertTrue(lease.peerHandshakeComplete.value)

        lease.dropRedundantStagedVault()

        assertContentEquals(
            fromSomebodyElse,
            bob.stagedSlot.readBytes(),
            "the record must describe the bytes its own sender pushed, not whatever took the slot",
        )
        assertTrue(bob.hasStagedVault(), "and they are still the user's to reconcile")
    }

    /**
     * Codex's re-push case, walked rather than assumed. A second push by the same peer, after its
     * pull, overwrites the single record and inherits this lease's id — so the drop that follows the
     * handshake is looking at bytes staged after it completed. Nothing is lost: the record describes
     * the newest push, and the newest push is kept because the live vault does not carry it.
     */
    @Test
    fun aSecondPushFromTheSamePeerAfterItsPullIsNotDroppedByThatHandshake() = runBlocking {
        bob.installVault(listOf(entry("shared", id = "1")))
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(
            alice.push(SyncArtifact.Passwords, entriesJson(listOf(entry("shared", id = "1"))), bob),
        )
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))
        assertTrue(lease.peerHandshakeComplete.value, "the drop is now armed for this lease")

        val second = listOf(entry("shared", id = "1"), entry("alice-only", id = "2"))
        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, entriesJson(second), bob))
        val bytes = bob.stagedSlot.readBytes()

        lease.dropRedundantStagedVault()

        assertTrue(bob.hasStagedVault(), "a re-push carrying a new row is not this session's leftover")
        assertContentEquals(bytes, bob.stagedSlot.readBytes(), "and it is untouched, under the same name")
    }

    /**
     * The restore is not allowed to clobber. A push landing *after* the check claimed the slot owns
     * that name, and it has already been answered 200 — so a copy that turns out not to be redundant
     * goes back only if the slot is still free, and otherwise stays under its own claimed name,
     * which [VaultStaging.isStagedVault] still recognises. Both reach the user; neither is lost.
     */
    @Test
    fun aCopyPutBackIntoAnOccupiedSlotDoesNotOverwriteWhatTookIt() = runBlocking {
        bob.installVault(listOf(entry("shared", id = "1"), entry("bob-only", id = "2")))
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        // Not subsumed, so the check has to put it back.
        val staged = listOf(entry("shared", id = "1"), entry("alice-only", id = "3"))
        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, entriesJson(staged), bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))
        assertTrue(lease.peerHandshakeComplete.value)

        val checkedBytes = bob.stagedSlot.readBytes()
        // The live-vault read inside the subsumption check runs with the slot already claimed.
        val landedDuringTheCheck = bob.sealed(entriesJson(listOf(entry("later", id = "1"))))
        bob.interceptNextVaultRead { bob.stagedSlot.writeBytes(landedDuringTheCheck) }

        lease.dropRedundantStagedVault()

        assertContentEquals(
            landedDuringTheCheck,
            bob.stagedSlot.readBytes(),
            "the arrival owns the slot; putting the checked copy back over it destroys a 200'd push",
        )
        val leftover = bob.stagedSlot.parentFile!!.listFiles()!!.single { it.name.startsWith(VaultStaging.CHECKING_PREFIX) }
        assertTrue(leftover.name.startsWith("${VaultStaging.CHECKING_PREFIX}0000000000000000001."))
        assertContentEquals(checkedBytes, leftover.readBytes())
        assertTrue(bob.hasStagedVault())
    }

    /**
     * A row the live vault already has, edited more recently by the peer. `mergeEntry` takes the
     * peer's copy, so Merge would change the vault and the prompt has to stay — the uuid being
     * present locally is not what "already carries it" means.
     */
    @Test
    fun aStagedRowNewerThanTheLiveOneSurvivesTheDrop() = runBlocking {
        bob.installVault(listOf(entry("shared", id = "1", dateCreated = 1_000L)))
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        val edited = entry("shared", id = "1", dateCreated = 2_000L).copy(password = "p-edited-on-alice")
        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, entriesJson(listOf(edited)), bob))
        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))
        assertTrue(lease.peerHandshakeComplete.value)
        val bytes = bob.stagedSlot.readBytes()

        lease.dropRedundantStagedVault()

        assertTrue(bob.hasStagedVault(), "the peer's newer edit is not something the live vault carries")
        assertContentEquals(bytes, bob.stagedSlot.readBytes())
    }

    /**
     * Length alone does not identify a push. The replacement here is the same plaintext resealed —
     * byte-identical in size, subsumed by the live vault, and a different file. Only the timestamp
     * separates it from the bytes the record was taken from.
     */
    @Test
    fun aSameLengthReplacementInTheSlotIsRecognisedByItsTimestamp() = runBlocking {
        bob.installVault(listOf(entry("shared", id = "1"), entry("bob-only", id = "2")))
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        val payload = entriesJson(listOf(entry("shared", id = "1")))
        assertIs<Outcome.Success<Unit>>(alice.push(SyncArtifact.Passwords, payload, bob))

        val stagedAt = bob.stagedSlot.lastModified()
        val resealed = bob.sealed(payload)
        assertEquals(bob.stagedSlot.length(), resealed.size.toLong(), "the replacement must be the same length")
        bob.stagedSlot.writeBytes(resealed)
        assertTrue(bob.stagedSlot.setLastModified(stagedAt + MTIME_STEP_MS), "the fixture needs a settable mtime")

        assertIs<Outcome.Success<ByteArray>>(alice.pull(SyncArtifact.Passwords, bob))
        assertTrue(lease.peerHandshakeComplete.value)

        lease.dropRedundantStagedVault()

        assertContentEquals(resealed, bob.stagedSlot.readBytes(), "a same-length file is still not the same file")
        assertTrue(bob.hasStagedVault())
    }

    /** Half a handshake is not attribution: a peer that only pushed may still be mid-session. */
    @Test
    fun aPushWithNoPullBehindItLeavesTheStagedVaultAlone() = runBlocking {
        bob.installVault(listOf(entry("shared", id = "1")))
        val lease = bob.lease(SyncOps.PASSWORDS, alice.fingerprint)

        assertIs<Outcome.Success<Unit>>(
            alice.push(SyncArtifact.Passwords, entriesJson(listOf(entry("shared", id = "9"))), bob),
        )
        assertFalse(lease.peerHandshakeComplete.value, "no pull yet")

        lease.dropRedundantStagedVault()

        assertTrue(bob.hasStagedVault(), "attribution needs both halves, not just the push")
    }

    // endregion

    // ------------------------------------------------------------------ fixture

    private inner class Peer(private val user: String, rsa: KeyPair, peerRsa: KeyPair) {
        val root: File = Files.createTempDirectory("lease-$user").toFile()
        val fingerprint: String = fingerprintOf(rsa.public.encoded)

        @Volatile
        var port: Int = 0
            private set

        /** How long each response waits after its handler returns, before Ktor hands it to Netty. */
        @Volatile
        var responseDelayMs: Long = 0

        /**
         * How long each write Netty would put on the socket is held first, asked per write: after Ktor
         * has handed the response over, as on a device whose network is slow to drain.
         */
        @Volatile
        var flushDelayMs: () -> Long = { 0 }

        private val platform = object : Platform() {
            override fun getLocalPath(): String = root.absolutePath
        }
        private val preferences = TestPreferences(user)
        private val crypto = JvmCryptoService()
        private val vaultCipher = PasswordVaultCipher(crypto)
        private val storage = InterceptingStorage(JvmPasswordDatabaseStorage(platform))
        private val devices = SingleTrustedDevice(
            TrustedDevice(
                name = "peer of $user",
                fingerprint = fingerprintOf(peerRsa.public.encoded),
                lastHost = "127.0.0.1",
            ),
        )
        private val syncTls = SyncTlsProvider(preferences, devices)
        private val hybrid = HybridKeyManager(platform, crypto, preferences, devices)
        private val mlDsa = MlDsaKeyManager(platform, crypto, preferences, devices)
        private val client = ArtifactSyncClient(syncTls, hybrid, mlDsa)

        private val repository = FileTransferRepository(
            platform = platform,
            coroutineScopeFacade = ImmediateScope(),
            coroutinesContextFacade = RealContexts,
            transferEventPersistence = NoopTransferEvents,
            passwordEventPersistence = NoopPasswordEvents,
            passwordDatabaseStorage = storage,
            pgpEventPersistence = NoopPgpEvents,
            keystoreEventPersistence = NoopKeystoreEvents,
            userPreferences = preferences,
            ipAddressProvider = LoopbackIp,
            syncTlsProvider = syncTls,
            hybridKeyManager = hybrid,
            mlDsaKeyManager = mlDsa,
            vaultCipher = vaultCipher,
            entryIdentity = PasswordEntryIdentity(JvmSha256Service()),
            qrPairingSession = unarmedQrPairingSession(),
            dataPort = 0,
            serverFactory = { engine ->
                object : DataServerHandle {
                    private val delegate = KtorDataServerHandle(engine)
                    override suspend fun start() {
                        // Head-most, so it holds the bytes the TLS layer has already encrypted.
                        val configure = engine.engineConfig.channelPipelineConfig
                        engine.engineConfig.channelPipelineConfig = {
                            configure()
                            addFirst("test-flush-delay", FlushDelay { flushDelayMs() })
                        }
                        delegate.start()
                        port = engine.boundPort()
                        // Holds every response between the handler and the socket; see responseDelayMs.
                        engine.application.sendPipeline.intercept(ApplicationSendPipeline.Before) {
                            responseDelayMs.takeIf { it > 0 }?.let { delay(it) }
                            proceed()
                        }
                    }

                    override suspend fun stop() = delegate.stop()
                }
            },
        )

        init {
            runBlocking {
                sessionScope().get<VaultSession>(named(VAULT_SESSION_HANDLE))
                    .bind(vaultCipher.createSession("$user-password").sessionKey)
                storage.write(user, vaultCipher.encryptVault(vaultOf(user), sessionKey()))
                File(root, "pgp/$user").apply { mkdirs() }
                    .resolve("key.asc").writeText("$user public key")
                File(root, "keystore/$user").apply { mkdirs() }
                    .resolve("shared.key").writeText("$user keystore entry")
            }
        }

        /** Takes a lease, starting this device's server on its first one. */
        suspend fun lease(artifact: String, peerFingerprint: String): SyncSessionLease =
            repository.startTransferServer(artifact, peerFingerprint).also { leases += it }

        suspend fun push(artifact: SyncArtifact, payload: ByteArray, to: Peer): Outcome<Unit> =
            client.push(artifact, payload, "vault-$user", devices.single(), to.port)

        suspend fun pull(artifact: SyncArtifact, from: Peer): Outcome<ByteArray> =
            client.pull(artifact, devices.single(), from.port)

        /** Replaces this device's live vault, the way a login-time write would leave it. */
        suspend fun installVault(entries: List<PasswordEntry>) {
            storage.write(user, vaultCipher.encryptVault(entriesJson(entries), sessionKey()))
        }

        val stagedSlot: File get() = File(root, "database/tmp/${VaultStaging.INBOUND_VAULT}")

        /** Bytes as this device's own staging path would have written them. */
        suspend fun sealed(plaintext: ByteArray): ByteArray = vaultCipher.encryptVault(plaintext, sessionKey())

        /** Run [block] inside the next live-vault read — the window a push is recorded across. */
        fun interceptNextVaultRead(block: () -> Unit) {
            storage.onNextRead = block
        }

        suspend fun hasStagedVault(): Boolean = repository.hasStagedVault()

        val pgpDir: File get() = File(root, "pgp/$user")

        val keystoreDir: File get() = File(root, "keystore/$user")

        fun pgpBundle(): ByteArray = DirectoryBundler.bundle(pgpDir)

        fun keystoreBundle(): ByteArray = DirectoryBundler.bundle(keystoreDir)

        fun syncPullRoutes(): Set<String> = repository.syncPullHandlers().keys

        fun uploadRoutes(): Set<String> = repository.artifactUploadHandlers().keys

        private suspend fun sessionScope() = KoinPlatform.getKoin()
            .getOrCreateScope("session-${preferences.getSessionId()}", named("sessionScope"))

        private suspend fun sessionKey(): VaultSessionKey =
            sessionScope().get<VaultSession>(named(VAULT_SESSION_HANDLE)).require()
    }

    /**
     * A vault store that runs one hook inside `read`. `processUploadedFile` reads the live vault
     * between publishing a push into the staging slot and recording what it staged, which is how a
     * second peer's arrival is made to land inside that window deterministically.
     */
    private class InterceptingStorage(
        private val delegate: PasswordDatabaseStorage,
    ) : PasswordDatabaseStorage by delegate {
        @Volatile
        var onNextRead: (() -> Unit)? = null

        override fun read(username: String): ByteArray {
            onNextRead?.let {
                onNextRead = null
                it()
            }
            return delegate.read(username)
        }
    }

    /** Holds every outbound write [delayMs] before passing it on, flushed, in order. */
    @ChannelHandler.Sharable
    private class FlushDelay(private val delayMs: () -> Long) : ChannelOutboundHandlerAdapter() {
        override fun write(ctx: ChannelHandlerContext, msg: Any, promise: ChannelPromise) {
            val delay = delayMs()
            if (delay <= 0) {
                ctx.write(msg, promise)
                return
            }
            ctx.executor().schedule({ ctx.writeAndFlush(msg, promise) }, delay, TimeUnit.MILLISECONDS)
        }
    }

    private fun awaitPortFree(port: Int, timeoutMs: Long = 5_000): Boolean {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000
        while (System.nanoTime() < deadline) {
            val refused = runCatching {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 250) }
            }.isFailure
            if (refused) return true
            Thread.sleep(25)
        }
        return false
    }

    private class TestPreferences(private val user: String) : UserPreferences {
        override suspend fun getUser(): AppUser = AppUser.LoggedIn(user, Password("hash", "salt"))
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId(): String = user
        override suspend fun clear() = Unit
    }

    private class SingleTrustedDevice(private val device: TrustedDevice) : TrustedDevicesRepository {
        fun single(): TrustedDevice = device
        override fun observeAll(): Flow<List<TrustedDevice>> = emptyFlow()
        override suspend fun getAll(): List<TrustedDevice> = listOf(device)
        override suspend fun add(device: TrustedDevice, expectedOwner: PairingOwner) = true
        override suspend fun remove(name: String) = Unit
        override suspend fun getByHost(host: String): TrustedDevice? = device.takeIf { it.lastHost == host }
        override suspend fun updateLastSync(name: String, host: String, timestampMs: Long) = Unit
        override suspend fun updateHost(name: String, host: String) = Unit
        override suspend fun updateAllowedOps(name: String, allowedOps: Set<String>) = Unit
        override suspend fun markSignedHybridPairingsForReverification() = Unit
    }

    // Per device, never shared: startTransferServer cancels and replaces transferScope, so one
    // instance would let Bob's start cancel Alice's notification scope out from under her.
    private class ImmediateScope : CoroutineScopeFacade {
        override val globalScope = CoroutineScope(Dispatchers.Unconfined + SupervisorJob())
        override var transferScope = CoroutineScope(Dispatchers.Unconfined + SupervisorJob())
    }

    private object RealContexts : CoroutinesContextFacade {
        override val io: CoroutineContext = Dispatchers.IO
        override val main: CoroutineContext = Dispatchers.Default
        override val default: CoroutineContext = Dispatchers.Default
        override val unconfined: CoroutineContext = Dispatchers.Unconfined
        override val errorHandler: CoroutineContext = Dispatchers.Default
    }

    private object NoopTransferEvents : TransferEventPersistence {
        override fun events(): Flow<TransferEvent> = emptyFlow()
        override suspend fun update(event: TransferEvent) = Unit
    }

    private object NoopPasswordEvents : PasswordEventPersistence {
        override fun events(): SharedFlow<PasswordEvent> = MutableSharedFlow()
        override suspend fun update(event: PasswordEvent) = Unit
    }

    private object NoopPgpEvents : PgpEventPersistence {
        override fun events(): SharedFlow<PgpEvent> = MutableSharedFlow()
        override suspend fun update(event: PgpEvent) = Unit
    }

    private object NoopKeystoreEvents : KeystoreEventPersistence {
        override fun events(): SharedFlow<KeystoreEvent> = MutableSharedFlow()
        override suspend fun update(event: KeystoreEvent) = Unit
    }

    private object LoopbackIp : IpAddressProvider {
        override suspend fun getLocalIpAddress(): String = "127.0.0.1"
        override suspend fun getLocalAddressCandidates(): List<LocalAddress> = emptyList()
    }

    private companion object {
        const val ALICE = "alice"
        const val BOB = "bob"

        val aliceRsa: KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val bobRsa: KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

        val VAULT_A: ByteArray = vaultOf(ALICE)
        val VAULT_B: ByteArray = vaultOf(BOB)

        /** A device neither peer has ever seen, so no inbound call can carry its pin. */
        const val STRANGER_FINGERPRINT = "AA:BB:CC:DD"

        /** Enough to separate two writes to one file on any filesystem this runs on. */
        const val MTIME_STEP_MS = 5_000L

        fun vaultOf(user: String): ByteArray = """{"$user":"vault"}""".encodeToByteArray()

        fun entriesJson(entries: List<PasswordEntry>): ByteArray =
            Json.encodeToString(entries).encodeToByteArray()

        /** [id] is the display ordinal, deliberately variable: it describes a list, not an entry. */
        fun entry(name: String, id: String, dateCreated: Long = 1_000L) = PasswordEntry(
            id = id,
            entryName = name,
            username = "u",
            password = "p-$name",
            website = "w",
            notes = "n",
            dateCreated = dateCreated,
            uuid = "uuid-$name",
        )

        fun rsaFor(scopeId: String): KeyPair = if (scopeId.endsWith(ALICE)) aliceRsa else bobRsa

        fun fingerprintOf(publicKeyBytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
            .digest(publicKeyBytes)
            .joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
    }
}
