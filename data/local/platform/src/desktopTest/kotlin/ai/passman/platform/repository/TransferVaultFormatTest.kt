package ai.passman.platform.repository

import ai.passman.crypto.CryptoKey
import ai.passman.crypto.CryptoService
import ai.passman.crypto.JvmCryptoService
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.platform.crypto.JvmSha256Service
import ai.passman.domain.settings.model.LocalAddress
import ai.passman.platform.network.IpAddressProvider
import ai.passman.platform.recovery.JvmPortableVaultRecovery
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.storage.VaultCopy
import ai.passman.platform.vault.JvmPortableCmsVaultFormat
import ai.passman.platform.vault.LegacyVaultWriter
import ai.passman.platform.vault.PortableVaultFormat
import ai.passman.platform.vault.VaultKind
import ai.passman.repo.Platform
import ai.passman.repo.crypto.HybridKeyManager
import ai.passman.repo.crypto.MlDsaKeyManager
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY_HANDLE
import ai.passman.repo.di.PUBLIC_ENCRYPTION_KEY_HANDLE
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import ai.passman.repo.tls.SyncTlsProvider
import ai.passman.domain.base.CoroutineScopeFacade
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.PairingOwner
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.repository.TrustedDevicesRepository
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.keystore.model.KeystoreEvent
import ai.passman.domain.keystore.persistence.KeystoreEventPersistence
import ai.passman.domain.password.model.EntryActivity
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.password.model.PasswordEvent
import ai.passman.domain.password.persistence.PasswordEventPersistence
import ai.passman.domain.pgp.model.PgpEvent
import ai.passman.domain.pgp.persistence.PgpEventPersistence
import ai.passman.domain.settings.ExecuteReconcileAction
import ai.passman.domain.settings.model.ReconcileAction
import ai.passman.domain.settings.model.TransferEvent
import ai.passman.domain.settings.persistence.TransferEventPersistence
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.security.KeyPairGenerator
import java.security.MessageDigest
import kotlin.coroutines.CoroutineContext
import kotlin.time.Clock
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import org.bouncycastle.util.encoders.Hex
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.dsl.module
import org.koin.mp.KoinPlatform

/**
 * The receive side's at-rest format.
 *
 * A payload that arrives over the wire is decrypted by the transport (suite v2/v3/v4 — that is
 * `EnvelopeCodec`'s business and Task 9's) and then has to be written *somewhere*. Before this change
 * it was re-sealed to the RSA at-rest format, which quietly reintroduced the exact wrapping the vault
 * migration removes: every sync would drag a migrated account back onto an RSA-wrapped vault, and the
 * `.premigration.v2` artifact would be describing a format the vault had returned to.
 *
 * The transport is deliberately not exercised here. Standing up two mTLS Netty servers to prove which
 * envelope the *storage* layer receives would test the network stack and assert almost nothing about
 * the vault, so the reconcile path — the public entry point that actually writes the vault — is what
 * is driven, with the staged file placed exactly as the receive handler places it.
 */
class TransferVaultFormatTest {

    private lateinit var root: File
    private lateinit var platform: Platform
    private lateinit var storage: JvmPasswordDatabaseStorage
    private lateinit var recorder: RecordingCryptoService
    private lateinit var vaultCipher: VaultCipher
    private lateinit var prefs: FakePreferences
    private lateinit var sessionKey: VaultSessionKey

    private val user = "alice"

    private val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    private val rsaPublic = CryptoKey(rsa.public)
    private val rsaPrivate = CryptoKey(rsa.private)

    @BeforeTest
    fun setUp() {
        root = Files.createTempDirectory("transfer-vault-format").toFile()
        platform = object : Platform() {
            override fun getLocalPath(): String = root.absolutePath
        }
        storage = JvmPasswordDatabaseStorage(platform)
        recorder = RecordingCryptoService(JvmCryptoService())
        vaultCipher = PasswordVaultCipher(recorder)
        prefs = FakePreferences()

        startKoin {
            modules(
                module {
                    scope(named("sessionScope")) {
                        scoped(named(VAULT_SESSION_HANDLE)) { VaultSession() }
                        scoped(named(PUBLIC_ENCRYPTION_KEY_HANDLE)) { rsaPublic }
                        scoped(named(PRIVATE_DECRYPTION_KEY_HANDLE)) { rsaPrivate }
                    }
                },
            )
        }
        sessionKey = vaultCipher.createSession("correct horse battery staple").sessionKey
        runBlocking {
            KoinPlatform.getKoin()
                .getOrCreateScope("session-${prefs.getSessionId()}", named("sessionScope"))
                .get<VaultSession>(named(VAULT_SESSION_HANDLE))
                .bind(sessionKey)
        }
    }

    @AfterTest
    fun tearDown() {
        stopKoin()
        root.deleteRecursively()
    }

    @Test
    fun `a reconciled overwrite persists the peer payload as suite five`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        stage(vaultCipher.encryptVault(json(entry("from-peer")), sessionKey))
        recorder.reset()

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Overwrite))

        assertTrue(isSuiteFive(storage.read(user)), "the reconciled vault must be suite 5")
        assertEquals(listOf("from-peer"), entryNames(storage.read(user)))
        assertEquals(0, recorder.encryptCalls, "an incoming payload must never be re-sealed as RSA v2")
        assertEquals(0, recorder.decryptCalls, "and a suite-5 staged file must not touch the RSA identity")
    }

    @Test
    fun `a reconciled merge persists the union as suite five`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        stage(vaultCipher.encryptVault(json(entry("from-peer")), sessionKey))
        recorder.reset()

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        assertTrue(isSuiteFive(storage.read(user)))
        assertEquals(listOf("from-peer", "gmail"), entryNames(storage.read(user)))
        assertEquals(0, recorder.encryptCalls)
    }

    /**
     * The reconcile merge keys on `uuid`, and neither side is guaranteed to have one.
     *
     * A vault written before the field existed carries no `uuid` key at all, and it survives in that
     * state indefinitely: a legacy vault already in name order takes `getPasswordEntries`'
     * `renumbered == entries` branch, so `migrateVault` re-seals the plaintext verbatim and the rows
     * on disk are still uuid-less afterwards. The staged file can be uuid-less for the simpler reason
     * that the peer has not upgraded.
     *
     * Without the derivation in front of it, `associateBy { it.uuid }` over such a list keys every
     * row under `""` and keeps the last — the whole local vault collapses to one entry, and that one
     * entry is what gets published. So this asserts the row count and the identities, not just the
     * format, and it is deliberately the only case in this file with more than one row a side.
     */
    @Test
    fun `a reconciled merge keeps every row on both sides and gives each one an identity`() = runBlocking<Unit> {
        val local = json(
            entry("gmail", username = "alice"),
            entry("gmail", username = "bob"),
            entry("zoom", username = "z"),
        )
        assertTrue(
            !local.decodeToString().contains("uuid"),
            "fixture precondition: a pre-uuid vault has no uuid key for the merge to key on",
        )
        storage.create(user, vaultCipher.encryptVault(local, sessionKey))
        stage(
            vaultCipher.encryptVault(
                json(
                    entry("bank", username = "b"),
                    entry("zoom", username = "z", dateCreated = 2_000L, password = "rotated"),
                ),
                sessionKey,
            ),
        )

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        val merged = storedEntries()
        assertEquals(listOf("bank", "gmail", "gmail", "zoom"), merged.map { it.entryName })
        assertEquals(listOf("b", "alice", "bob", "z"), merged.map { it.username }, "no row on either side is lost")
        assertEquals("rotated", merged.first { it.entryName == "zoom" }.password, "the newer copy still wins")
        assertTrue(merged.none { it.uuid.isEmpty() }, "a published row with no identity cannot be addressed")
        assertEquals(merged.size, merged.map { it.uuid }.toSet().size, "and no two rows may share one")
    }

    /**
     * Obligation 11's second half: this merge site must apply the same both-arms union rule as
     * `LocalPasswordRepository.mergePasswordEntries` — see that method's KDoc for why a
     * winner-arm-only implementation is broken. The local row wins on `dateCreated` here, which is
     * deliberately the harder direction: a merge that only unions when the staged row wins would drop
     * the staged row's disjoint activity record and never consult its earlier `createdAt`.
     */
    @Test
    fun `a reconciled merge unions activity from both sides even when the local row wins on dateCreated`() = runBlocking<Unit> {
        val local = entry("gmail", dateCreated = 2_000L).copy(
            createdAt = 2_000L,
            activity = listOf(EntryActivity(1_000L, EntryActivity.KIND_CREATED), EntryActivity(2_000L, EntryActivity.KIND_EDITED)),
        )
        storage.create(user, vaultCipher.encryptVault(json(local), sessionKey))

        val staged = entry("gmail", dateCreated = 500L).copy(
            createdAt = 100L,
            activity = listOf(EntryActivity(100L, "peer-only")),
        )
        stage(vaultCipher.encryptVault(json(staged), sessionKey))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        val merged = storedEntries().single { it.entryName == "gmail" }
        assertEquals(2_000L, merged.dateCreated, "fixture precondition: the local row wins on dateCreated")
        assertEquals(
            listOf(
                EntryActivity(100L, "peer-only"),
                EntryActivity(1_000L, EntryActivity.KIND_CREATED),
                EntryActivity(2_000L, EntryActivity.KIND_EDITED),
            ),
            merged.activity,
            "the staged row's disjoint activity must be unioned in even though it lost the scalar comparison",
        )
        assertEquals(100L, merged.createdAt, "the earlier createdAt must be taken even though its row lost dateCreated")
    }

    /**
     * Obligation 6's missing direction at this merge site. Every other `createdAt` fixture here gives
     * the *winning* row the smaller-or-equal `createdAt`, so `minNonZero(existingEntry.createdAt,
     * pass.createdAt)` in the "staged row wins" arm is indistinguishable from a bare `pass.createdAt` —
     * the winner's own value is already the minimum. Here the staged row wins on `dateCreated` but
     * carries the *later* `createdAt`, so only an actual `min()` produces the local row's earlier value.
     */
    @Test
    fun `a reconciled merge takes the local row's earlier createdAt even when the staged row wins on dateCreated`() = runBlocking<Unit> {
        val local = entry("gmail", dateCreated = 100L).copy(createdAt = 10L)
        storage.create(user, vaultCipher.encryptVault(json(local), sessionKey))

        val staged = entry("gmail", dateCreated = 200L, password = "rotated").copy(createdAt = 999L)
        stage(vaultCipher.encryptVault(json(staged), sessionKey))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        val merged = storedEntries().single { it.entryName == "gmail" }
        assertEquals(200L, merged.dateCreated, "fixture precondition: the staged row wins on dateCreated")
        assertEquals(10L, merged.createdAt, "the local row's earlier createdAt must survive even though its row lost dateCreated")
    }

    /** Obligation 7's merge half, pinned at this site too. */
    @Test
    fun `cap holds after a reconciled merge, keeping the newest`() = runBlocking<Unit> {
        val local = entry("gmail", dateCreated = 19L).copy(
            activity = (0L..19L).map { EntryActivity(it, EntryActivity.KIND_EDITED) },
        )
        storage.create(user, vaultCipher.encryptVault(json(local), sessionKey))

        val staged = entry("gmail", dateCreated = 20L).copy(
            activity = listOf(EntryActivity(20L, EntryActivity.KIND_EDITED)),
        )
        stage(vaultCipher.encryptVault(json(staged), sessionKey))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        val merged = storedEntries().single { it.entryName == "gmail" }
        assertEquals(20, merged.activity.size, "capped at MAX_ACTIVITY")
        assertEquals((1L..20L).toList(), merged.activity.map { it.at }, "the newest 20 survive, oldest dropped")
    }

    // ---------------------------------------------------------- deletion tombstones

    /*
     * The reconciler is the *second* merge site — `LocalPasswordRepository.mergePasswordEntries` is
     * the first — and having two implementations of one rule is the risk this section exists for.
     * Both now share the pairwise decision (`mergeEntry`), but "they share it" is the claim under
     * test, so every tombstone case pinned in `EntryIdentityTest` is pinned here as well, against the
     * reconcile path's own decode/merge/write.
     */

    /** A local deletion must survive a staged file that still holds the row. */
    @Test
    fun `a reconciled merge does not resurrect a row the local vault has tombstoned`() = runBlocking<Unit> {
        val live = entry("gmail", dateCreated = 1_000L)
        storage.create(user, vaultCipher.encryptVault(json(live.tombstonedAt(realNow), entry("bank")), sessionKey))
        stage(vaultCipher.encryptVault(json(live), sessionKey))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        val merged = storedEntries()
        assertEquals(listOf("bank", "gmail"), merged.map { it.entryName }, "the row stays, as a tombstone")
        assertTrue(
            merged.single { it.entryName == "gmail" }.isTombstoned,
            "a staged file that predates the deletion must not bring the entry back to life",
        )
    }

    /** And the mirror: the staged file carries the deletion, the local vault still has the row. */
    @Test
    fun `a reconciled merge adopts a deletion the staged file carries`() = runBlocking<Unit> {
        val live = entry("gmail", dateCreated = 1_000L)
        storage.create(user, vaultCipher.encryptVault(json(live), sessionKey))
        stage(vaultCipher.encryptVault(json(live.tombstonedAt(realNow)), sessionKey))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        assertTrue(storedEntries().single().isTombstoned)
    }

    /**
     * Delete beats a newer edit at this site too, in both directions — the tombstone is checked ahead
     * of the `dateCreated` comparison, so the row the deletion was stamped on is the row that wins.
     */
    @Test
    fun `a reconciled merge lets a deletion beat a newer edit from either side`() = runBlocking<Unit> {
        val base = entry("gmail", dateCreated = 1_000L, password = "original")
        storage.create(user, vaultCipher.encryptVault(json(base.tombstonedAt(realNow)), sessionKey))
        stage(vaultCipher.encryptVault(json(base.copy(dateCreated = 9_000L, password = "rotated")), sessionKey))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        val staleWins = storedEntries().single()
        assertTrue(staleWins.isTombstoned, "the staged row's newer dateCreated must not undo the deletion")
        assertEquals("original", staleWins.password, "the deleted copy takes the row outright")

        // Now the other direction: the local row is the newer edit, the staged file is the tombstone.
        storage.write(user, vaultCipher.encryptVault(json(base.copy(dateCreated = 9_000L, password = "rotated")), sessionKey))
        stage(vaultCipher.encryptVault(json(base.tombstonedAt(realNow)), sessionKey))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        val mirrored = storedEntries().single()
        assertTrue(mirrored.isTombstoned, "and a local row that is newer must not undo the staged deletion")
        assertEquals("original", mirrored.password)
    }

    /** The eviction exemption, at this site: twenty-five newer edits must not age the tombstone out. */
    @Test
    fun `a reconciled merge never lets the cap evict a tombstone`() = runBlocking<Unit> {
        val deletedAt = realNow - 10_000L
        val local = entry("gmail", dateCreated = 1_000L).copy(
            activity = listOf(EntryActivity(deletedAt, EntryActivity.KIND_DELETED)),
        )
        storage.create(user, vaultCipher.encryptVault(json(local), sessionKey))
        stage(
            vaultCipher.encryptVault(
                json(
                    entry("gmail", dateCreated = 2_000L).copy(
                        activity = (1L..25L).map { EntryActivity(deletedAt + it, EntryActivity.KIND_EDITED) },
                    ),
                ),
                sessionKey,
            ),
        )

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        val merged = storedEntries().single()
        assertEquals(20, merged.activity.size, "the cap still holds in total")
        assertTrue(merged.isTombstoned, "the tombstone is the oldest record on the row and must still outrank them")
    }

    /** Expiry, at this site: a tombstone past its window is reaped along with the row it sits on. */
    @Test
    fun `a reconciled merge drops a tombstone past ninety days`() = runBlocking<Unit> {
        val expired = entry("gmail", dateCreated = 1_000L).tombstonedAt(realNow - TOMBSTONE_TTL_MILLIS - 1_000L)
        storage.create(user, vaultCipher.encryptVault(json(expired, entry("bank")), sessionKey))
        stage(vaultCipher.encryptVault(json(entry("zoom")), sessionKey))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        assertEquals(
            listOf("bank", "zoom"),
            storedEntries().map { it.entryName },
            "an expired tombstone must be reaped rather than carried forever",
        )
    }

    /** Tombstones do not take display ordinals from the live rows the merge renumbers. */
    @Test
    fun `a reconciled merge does not spend an ordinal on a tombstone`() = runBlocking<Unit> {
        storage.create(
            user,
            vaultCipher.encryptVault(
                json(entry("apple"), entry("bank").tombstonedAt(realNow), entry("cat")),
                sessionKey,
            ),
        )
        stage(vaultCipher.encryptVault(json(entry("zoom")), sessionKey))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        val merged = storedEntries()
        assertEquals(listOf("1", "2", "3"), merged.filterNot { it.isTombstoned }.map { it.id })
        assertEquals(TOMBSTONE_ORDINAL, merged.single { it.isTombstoned }.id)
    }

    /**
     * The same derivation on the Overwrite branch, where the failure is quieter: nothing is lost in
     * the moment, but every row lands in the vault without an identity, so the next mutation cannot
     * address one and the next merge collapses them all.
     */
    @Test
    fun `a reconciled overwrite gives the peer rows their identities`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        stage(
            vaultCipher.encryptVault(
                json(entry("bank", username = "b"), entry("zoom", username = "z")),
                sessionKey,
            ),
        )

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Overwrite))

        val stored = storedEntries()
        assertEquals(listOf("bank", "zoom"), stored.map { it.entryName })
        assertTrue(stored.none { it.uuid.isEmpty() }, "the peer's rows must arrive addressable")
        assertEquals(stored.size, stored.map { it.uuid }.toSet().size)
    }

    /**
     * A staged file left behind by a build that still wrote the RSA at-rest format. It has to keep
     * being readable — the user may update with one already sitting in `database/tmp` — but what
     * lands in the vault is suite 5 regardless of what arrived.
     */
    @Test
    fun `a legacy staged file is read but re-persisted as suite five`() = runBlocking<Unit> {
        val legacyVault = JvmCryptoService().encryptBytes(json(entry("gmail")), rsaPublic)
        storage.create(user, legacyVault)
        stage(JvmCryptoService().encryptBytes(json(entry("from-peer")), rsaPublic))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        assertTrue(isSuiteFive(storage.read(user)), "the vault never goes back to RSA wrapping")
        assertEquals(listOf("from-peer", "gmail"), entryNames(storage.read(user)))
        assertContentEquals(
            legacyVault,
            File(root, "database/${user.hashCode()}_encrypted_passman.database.premigration.v2").readBytes(),
            "a reconcile that converts a legacy vault owes the user the same downgrade copy a login does",
        )
    }

    /**
     * The compatibility policy has one absolute in it: no suite-5 vault replaces a legacy one without
     * `.premigration.v2` beside it. Reconcile is the only write path that can convert a vault without
     * going through `LocalPasswordRepository`, so the rule has to hold here too.
     *
     * On **Merge** it is enforced. The local vault decrypted a few lines earlier, so there is
     * something to lose and aborting costs the user nothing but a retry — exactly the trade the login
     * path makes.
     */
    @Test
    fun `a merge that cannot retain the downgrade copy leaves the legacy vault untouched`() = runBlocking<Unit> {
        val legacyVault = JvmCryptoService().encryptBytes(json(entry("gmail")), rsaPublic)
        storage.create(user, legacyVault)
        val received = vaultCipher.encryptVault(json(entry("from-peer")), sessionKey)
        stage(received)

        val outcome = repository(storage = FailingRetentionStorage(storage))
            .executeReconcileAction(ReconcileAction.Merge)

        assertIs<Outcome.Error>(outcome)
        assertContentEquals(
            legacyVault,
            storage.read(user),
            "an unretained legacy vault must not be converted by a reconcile either",
        )
        // The staged payload is still there, so the user can simply try again.
        assertContentEquals(received, File(root, "database/tmp/${user.hashCode()}").readBytes())
        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))
        assertTrue(isSuiteFive(storage.read(user)))
    }

    /** The downgrade copy remains optional on Overwrite when the local vault opens. */
    @Test
    fun `an overwrite proceeds when the downgrade copy cannot be retained`() = runBlocking<Unit> {
        storage.create(user, JvmCryptoService().encryptBytes(json(entry("gmail")), rsaPublic))
        stage(vaultCipher.encryptVault(json(entry("from-peer")), sessionKey))

        val outcome = repository(storage = FailingRetentionStorage(storage))
            .executeReconcileAction(ReconcileAction.Overwrite)

        assertIs<Outcome.Success<Unit>>(outcome)
        assertEquals(listOf("from-peer"), entryNames(storage.read(user)))
    }

    /**
     * The reconcile decoder follows the same strictness decision as the repository's
     * (`VaultDecoderStrictnessTest`): an unknown key is a newer build's field, not damage — damage
     * never reaches the JSON, because the staged file has to pass an AEAD tag first. A strict
     * reconcile here would strand exactly the user reconcile exists for: one device upgraded, the
     * other behind by one field.
     */
    @Test
    fun `a staged file carrying a field from a newer build still reconciles`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        val futureRow =
            """[{"id":"1","entryName":"from-newer-peer","username":"u","password":"p","website":"w",""" +
                """"notes":"n","dateCreated":2000,"uuid":"u-future","recoveryCodes":["a","b"]}]"""
        stage(vaultCipher.encryptVault(futureRow.encodeToByteArray(), sessionKey))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        assertEquals(listOf("from-newer-peer", "gmail"), entryNames(storage.read(user)))
    }

    @Test
    fun `a staged file that does not decrypt leaves the vault untouched`() = runBlocking<Unit> {
        val vault = vaultCipher.encryptVault(json(entry("gmail")), sessionKey)
        storage.create(user, vault)
        stage("shredded".encodeToByteArray())
        val events = RecordingPasswordEvents()
        val execute = ExecuteReconcileAction(repository(), events)

        val error = assertIs<Outcome.Error>(execute(ReconcileAction.Merge))

        assertEquals("Failed to reconcile 1 staged password database(s)", error.message)
        assertTrue(events.recorded.isEmpty())

        assertContentEquals(vault, storage.read(user), "an unreadable staged file must not cost the user their vault")
    }

    // ---------------------------------------------------------------- setup

    /**
     * The name an inbound vault is staged under is the **receiver's** decision.
     *
     * It used to be whatever the upload carried, and the sender built that from its own
     * `userName.hashCode()` — while the reconcile action only ever looked for a file named after
     * this device's username. Two devices with different account names therefore staged a file
     * nothing would read: Merge and Overwrite both returned Success, the vault did not change, and
     * the copy stayed in `database/tmp` for good. The bug hid because `stage()` in this file writes
     * under the receiver's hash, which is the single case where the two names agree.
     */
    @Test
    fun `a vault staged under the inbound name is the one reconcile consumes`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        stageInbound(vaultCipher.encryptVault(json(entry("from-peer")), sessionKey))

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))

        assertEquals(listOf("from-peer", "gmail"), entryNames(storage.read(user)))
        assertFalse(
            File(root, "database/tmp/${VaultStaging.INBOUND_VAULT}").exists(),
            "a consumed staged vault is deleted, not left to be merged again later",
        )
    }

    /**
     * A reconcile is a read, a decrypt, a merge and an encrypt — hundreds of milliseconds in which
     * the person can save an entry in the foreground. The publish used to be unconditional, so that
     * entry was computed away: it existed in the bytes the reconcile never re-read, and the write
     * put the older set back.
     *
     * The interfering storage below saves a row immediately after the reconcile reads the vault,
     * which is precisely the window. The compare-and-swap has to notice and re-run the merge against
     * what actually landed.
     */
    @Test
    fun `a merge keeps an entry saved while it was being computed`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        stageInbound(vaultCipher.encryptVault(json(entry("from-peer")), sessionKey))
        val interfering = InterferingStorage(storage) {
            storage.write(user, vaultCipher.encryptVault(json(entry("gmail"), entry("typed-just-now")), sessionKey))
        }

        assertIs<Outcome.Success<Unit>>(repository(storage = interfering).executeReconcileAction(ReconcileAction.Merge))

        assertEquals(
            listOf("from-peer", "gmail", "typed-just-now"),
            entryNames(storage.read(user)),
            "the foreground save must survive the reconcile that ran across it",
        )
    }

    /**
     * Overwrite means "take the peer's copy", and it still does after a retry — the guard here is
     * that adding the compare-and-swap did not quietly turn Overwrite into a merge.
     */
    @Test
    fun `an overwrite still takes the peer copy when the vault changed underneath it`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        stageInbound(vaultCipher.encryptVault(json(entry("from-peer")), sessionKey))
        val interfering = InterferingStorage(storage) {
            storage.write(user, vaultCipher.encryptVault(json(entry("gmail"), entry("typed-just-now")), sessionKey))
        }

        assertIs<Outcome.Success<Unit>>(
            repository(storage = interfering).executeReconcileAction(ReconcileAction.Overwrite),
        )

        assertEquals(listOf("from-peer"), entryNames(storage.read(user)))
    }

    /**
     * A push that lands while a reconcile is running must not be thrown away.
     *
     * The reconcile reads the staged bytes, then spends a decrypt and a merge on them, and finally
     * deletes the file it consumed — by name. The receive handler writes to that same name, so
     * without a capture the delete removes a payload nobody ever read, after k2k has already told
     * its sender the upload succeeded. Here the interference writes a second inbound vault during
     * the merge; it has to still be there afterwards, ready for the next reconcile.
     */
    @Test
    fun `a push that arrives mid-reconcile is not deleted unread`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        stageInbound(vaultCipher.encryptVault(json(entry("from-peer")), sessionKey))
        val secondPush = vaultCipher.encryptVault(json(entry("from-second-peer")), sessionKey)
        val interfering = InterferingStorage(storage) { stageInbound(secondPush) }

        assertIs<Outcome.Success<Unit>>(repository(storage = interfering).executeReconcileAction(ReconcileAction.Merge))

        assertEquals(listOf("from-peer", "gmail"), entryNames(storage.read(user)))
        assertContentEquals(
            secondPush,
            File(root, "database/tmp/${VaultStaging.INBOUND_VAULT}").readBytes(),
            "the vault that arrived during the merge is the next reconcile's payload, not garbage",
        )
    }

    @Test
    fun `a push received while applying the oldest capture waits for the next reconcile`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("local")), sessionKey))
        stageInbound(vaultCipher.encryptVault(json(entry("second")), sessionKey))
        val first = File(root, "database/tmp/${VaultStaging.RECONCILING_VAULT}")
        first.writeBytes(vaultCipher.encryptVault(json(entry("first")), sessionKey))
        assertTrue(first.setLastModified(1_700_000_000_000L))
        val next = vaultCipher.encryptVault(json(entry("third")), sessionKey)
        val interfering = InterferingStorage(storage) { stageInbound(next) }

        assertIs<Outcome.Success<Unit>>(repository(interfering).executeReconcileAction(ReconcileAction.Merge))
        assertEquals(listOf("first", "local", "second"), entryNames(storage.read(user)))
        assertContentEquals(next, File(root, "database/tmp/${VaultStaging.INBOUND_VAULT}").readBytes())
    }

    /** An upload that died mid-write leaves a temp file, and Delete is what clears it. */
    @Test
    fun `delete also clears a partial upload left behind by a crash`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        File(root, "database/tmp").mkdirs()
        val orphan = File(root, "database/tmp/${VaultStaging.INCOMING_PREFIX}abc123")
            .apply { writeBytes(byteArrayOf(9, 9, 9)) }

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Delete))

        assertFalse(orphan.exists(), "a half-written inbound vault is nobody's payload")
    }

    /**
     * Delete means "discard the inbound vault", not "empty the temp directory" — which is also
     * k2k's upload staging area, where an in-flight transfer's `.part` file has to survive until
     * the upload completes.
     */
    @Test
    fun `delete removes the staged vault and leaves an in-flight upload alone`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        stageInbound(vaultCipher.encryptVault(json(entry("from-peer")), sessionKey))
        val tmp = File(root, "database/tmp")
        for (name in listOf(
            VaultStaging.RECONCILING_VAULT,
            "${VaultStaging.RECONCILING_VAULT}.first",
            "${VaultStaging.RECONCILING_VAULT}.second",
            "${VaultStaging.CHECKING_PREFIX}pending",
            user.hashCode().toString(),
        )) {
            File(tmp, name).writeBytes(byteArrayOf(9))
        }
        val inFlight = File(root, "database/tmp/passwords.1234.part").apply { writeBytes(byteArrayOf(1, 2, 3)) }

        val partial = File(tmp, "${VaultStaging.RECONCILING_VAULT}.1234.part").apply { writeBytes(byteArrayOf(4)) }

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Delete))

        assertFalse(File(root, "database/tmp/${VaultStaging.INBOUND_VAULT}").exists())
        assertTrue(inFlight.isFile, "another transfer's temp file is not this action's to delete")
        assertEquals(setOf(inFlight, partial), tmp.listFiles()!!.toSet())
        assertFalse(repository().hasStagedVault())
    }

    /**
     * A staged vault has to be discoverable by *asking*, not only by having been present for the one
     * `TransferEvent` that announced it.
     *
     * That event is a rendezvous channel the Transfer screen collects while it is composed, and it
     * replays nothing. Every arrival that lands while the screen is closed - which is every Sync push,
     * because Sync runs from Settings - therefore staged a vault and told nobody. The file itself is
     * the durable record; these tests are the read side of it.
     */
    @Test
    fun `a staged inbound vault is reported to a screen that has only just opened`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        stageInbound(vaultCipher.encryptVault(json(entry("from-peer")), sessionKey))

        assertTrue(repository().hasStagedVault())
    }

    /**
     * The case that has no other route at all: a reconcile captured the staged file by rename and
     * then died - the idle lock navigating the screen away is the likely cause - leaving the capture
     * behind under the working name. No event will ever be emitted for it again, so unless the
     * directory is read this vault is unreachable for the rest of the account's life.
     */
    @Test
    fun `a capture left behind by an interrupted reconcile is still reported`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        File(root, "database/tmp").mkdirs()
        File(root, "database/tmp/${VaultStaging.RECONCILING_VAULT}")
            .writeBytes(vaultCipher.encryptVault(json(entry("from-peer")), sessionKey))

        assertTrue(repository().hasStagedVault())
    }

    @Test
    fun `an empty staging directory reports nothing to reconcile`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        File(root, "database/tmp").mkdirs()

        assertFalse(repository().hasStagedVault())
    }

    /** No staging directory at all - the ordinary state of an account that has never received. */
    @Test
    fun `an account that has never received anything reports nothing to reconcile`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))

        assertFalse(repository().hasStagedVault())
    }

    /**
     * A half-written upload is not a vault. `executeReconcileAction` skips it - only Delete touches
     * it - so offering the prompt for one would put up a dialog whose every button is a no-op.
     */
    @Test
    fun `an upload still being written is not reported as a staged vault`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        File(root, "database/tmp").mkdirs()
        File(root, "database/tmp/${VaultStaging.INCOMING_PREFIX}0f3c").writeBytes(byteArrayOf(1, 2, 3))

        assertFalse(repository().hasStagedVault())
    }

    /**
     * The same `exists` guard the reconcile loop itself enters on. Without a local vault Merge and
     * Overwrite both walk straight past the staged file and report Success having done nothing - the
     * silent no-op shape, on a screen the user opened precisely to resolve something.
     *
     * Deliberately narrower than Delete, which has no such guard and would clear the file. See
     * `VaultReconciler.hasStagedVault` for why that asymmetry is the side to err on.
     */
    @Test
    fun `a staged vault with no local vault for merge to enter on is not reported`() = runBlocking<Unit> {
        stageInbound(vaultCipher.encryptVault(json(entry("from-peer")), sessionKey))

        assertFalse(repository().hasStagedVault())

        // The half this is trading away, stated rather than left to be discovered: with no live
        // vault the consuming actions really do nothing, which is what makes hiding the prompt the
        // better of the two wrong answers.
        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))
        assertTrue(
            File(root, "database/tmp/${VaultStaging.INBOUND_VAULT}").isFile,
            "merge without a live vault leaves the staged file exactly where it was",
        )
    }

    /**
     * A directory is not a vault, whatever it is called. Offering one gets it renamed onto the
     * working name and then failed on `readBytes` - a prompt that can only end in an error.
     */
    @Test
    fun `a directory under a staged vault's name is not reported`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("gmail")), sessionKey))
        File(root, "database/tmp/${VaultStaging.INBOUND_VAULT}").mkdirs()

        assertFalse(repository().hasStagedVault())
    }

    @Test
    fun `merging an empty staged vault preserves both local twins byte for byte`() = runBlocking<Unit> {
        val twins = json(entry("bank", password = "one"), entry("bank", password = "two"))
        val live = vaultCipher.encryptVault(twins, sessionKey)
        storage.create(user, live)
        val backup = File(root, "database/${user.hashCode()}_encrypted_passman.database.bak")
        backup.writeBytes(byteArrayOf(7))
        for (empty in listOf(ByteArray(0), json())) {
            stageInbound(vaultCipher.encryptVault(empty, sessionKey))
            assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))
            assertContentEquals(live, storage.read(user))
            assertContentEquals(byteArrayOf(7), backup.readBytes())
            assertFalse(File(root, "database/tmp/${VaultStaging.INBOUND_VAULT}").exists())
            assertFalse(File(root, "database/tmp/${VaultStaging.RECONCILING_VAULT}").exists())
            assertTrue(captures().isEmpty())
        }
    }

    @Test
    fun `an empty merge still requires a readable live vault`() = runBlocking<Unit> {
        val damaged = byteArrayOf(1, 2, 3)
        storage.create(user, damaged)
        val incoming = vaultCipher.encryptVault(json(), sessionKey)
        stageInbound(incoming)
        val repo = repository()
        assertIs<Outcome.Error>(repo.executeReconcileAction(ReconcileAction.Merge))
        assertContentEquals(damaged, storage.read(user))
        assertContentEquals(incoming, captures().single().readBytes())
        val empty = vaultCipher.encryptVault(ByteArray(0), sessionKey)
        storage.write(user, empty)
        assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Merge))
        assertContentEquals(empty, storage.read(user))
    }

    @Test
    fun `overwrite refuses zero bytes but accepts an explicit empty list`() = runBlocking<Unit> {
        val live = vaultCipher.encryptVault(json(entry("bank")), sessionKey)
        storage.create(user, live)
        val backup = File(root, "database/${user.hashCode()}_encrypted_passman.database.bak")
        backup.writeBytes(byteArrayOf(7))
        val incoming = vaultCipher.encryptVault(ByteArray(0), sessionKey)
        stageInbound(incoming)
        val repo = repository()
        val error = assertIs<Outcome.Error>(repo.executeReconcileAction(ReconcileAction.Overwrite))
        assertEquals("The received vault was empty and was kept.", error.message)
        assertContentEquals(live, storage.read(user))
        assertContentEquals(byteArrayOf(7), backup.readBytes())
        val staged = captures().single()
        assertContentEquals(incoming, staged.readBytes())
        staged.writeBytes(vaultCipher.encryptVault(json(), sessionKey))
        assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Overwrite))
        assertTrue(storedEntries().isEmpty())
    }

    @Test
    fun `overwrite must retain a truncated vault even when its format is unrecognizable`() = runBlocking<Unit> {
        val format = JvmPortableCmsVaultFormat(JvmPortableVaultRecovery(platform, JvmSecureRandomService()))
        val damaged = format.seal(user, json(entry("local")), sessionKey).copyOf(3)
        assertEquals(VaultKind.NotPortable, format.kind(damaged))
        storage.create(user, damaged)
        val incoming = vaultCipher.encryptVault(json(entry("peer")), sessionKey)
        stageInbound(incoming)
        val blocked = repository(FailingRetentionStorage(storage), format)
        assertIs<Outcome.Error>(blocked.executeReconcileAction(ReconcileAction.Overwrite))
        assertContentEquals(damaged, storage.read(user))
        assertContentEquals(incoming, captures().single().readBytes())

        val repo = repository(portableVaultFormat = format)
        assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Overwrite))
        val hash = Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(damaged))
        val saved = File(root, "database/${user.hashCode()}_encrypted_passman.database.unreadable.$hash")
        assertContentEquals(damaged, saved.readBytes())
        assertEquals(VaultKind.Current, format.kind(storage.read(user)))
    }

    @Test
    fun mergeAndOverwriteRequireTheRsaCopyAndNeverFileCurrentVaults() = runBlocking<Unit> {
        val recovery = JvmPortableVaultRecovery(platform, JvmSecureRandomService())
        val format = JvmPortableCmsVaultFormat(recovery)
        val writer = LegacyVaultWriter(root, user)
        writer.install(2, sessionKey)
        val repo = repository(portableVaultFormat = format)
        val blocked = repository(FailingRetentionStorage(storage), format)
        for (action in listOf(ReconcileAction.Merge, ReconcileAction.Overwrite)) {
            val rsa = writer.seal(json(entry("local")))
            storage.create(user, rsa)
            stageInbound(vaultCipher.encryptVault(json(entry("peer")), sessionKey))
            assertIs<Outcome.Error>(blocked.executeReconcileAction(action))
            assertContentEquals(rsa, storage.read(user))
            assertEquals(3.toByte(), recovery.readRecord(user, sessionKey).version)
            assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(action))
            val hash = Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(rsa))
            val name = "${user.hashCode()}_encrypted_passman.database.premigration.cms-rsa.$hash"
            assertContentEquals(rsa, File(root, "database/$name").readBytes())
            val current = storage.read(user)
            assertEquals(VaultKind.Current, format.kind(current))
            val plain = format.open(user, current, sessionKey)
            val rows = Json.decodeFromString<List<PasswordEntry>>(plain.decodeToString())
            val expected = if (action == ReconcileAction.Merge) listOf("local", "peer") else listOf("peer")
            assertEquals(expected, rows.map { it.entryName }.sorted())
            stageInbound(vaultCipher.encryptVault(json(entry("next")), sessionKey))
            assertIs<Outcome.Success<Unit>>(blocked.executeReconcileAction(action))
            assertFalse(File(root, "database/${user.hashCode()}_encrypted_passman.database.premigration.v2").exists())
        }
    }

    @Test
    fun overwriteAfterRecordDeletionKeepsBothFilesAndCreatesNothing() = runBlocking<Unit> {
        val format = JvmPortableCmsVaultFormat(JvmPortableVaultRecovery(platform, JvmSecureRandomService()))
        val live = format.seal(user, json(entry("local")), sessionKey)
        storage.create(user, live)
        val incoming = vaultCipher.encryptVault(json(entry("peer")), sessionKey)
        stageInbound(incoming)
        val record = File(root, "keystore/$user/portable-recovery.pmk")
        assertTrue(record.delete())
        val repo = repository(portableVaultFormat = format)
        assertIs<Outcome.Error>(repo.executeReconcileAction(ReconcileAction.Overwrite))
        assertContentEquals(live, storage.read(user))
        assertContentEquals(incoming, captures().single().readBytes())
        assertFalse(record.exists())
        assertFalse(File(root, "database").listFiles()!!.any { ".unreadable." in it.name })
    }

    @Test
    fun `two failed overwrites keep both vaults until the record is restored`() = retryOverwrites(restart = false)

    @Test
    fun `both failed overwrites survive reopening the repository`() = retryOverwrites(restart = true)

    private fun retryOverwrites(restart: Boolean) = runBlocking<Unit> {
        fun format() = JvmPortableCmsVaultFormat(JvmPortableVaultRecovery(platform, JvmSecureRandomService()))
        val live = format().seal(user, json(entry("local")), sessionKey)
        storage.create(user, live)
        val record = File(root, "keystore/$user/portable-recovery.pmk")
        val saved = record.readBytes()
        assertTrue(record.delete())
        val repo = repository(portableVaultFormat = format())
        fun reopen() = if (restart) repository(portableVaultFormat = format()) else repo
        val first = vaultCipher.encryptVault(json(entry("first")), sessionKey)
        val second = vaultCipher.encryptVault(json(entry("second")), sessionKey)
        stageInbound(first)
        assertIs<Outcome.Error>(repo.executeReconcileAction(ReconcileAction.Overwrite))
        val captured = captures().single()
        assertTrue(captured.name.startsWith("${VaultStaging.RECONCILING_VAULT}.0000000000000000001."))
        assertContentEquals(first, captured.readBytes())
        assertTrue(captured.setLastModified(1_700_000_000_000L))
        assertTrue(reopen().hasStagedVault())

        stageInbound(second)
        assertIs<Outcome.Error>(reopen().executeReconcileAction(ReconcileAction.Overwrite))
        assertEquals(2, captures().size)
        assertContentEquals(first, captured.readBytes())
        val later = captures().single { it != captured }
        assertTrue(later.name.startsWith("${VaultStaging.RECONCILING_VAULT}.0000000000000000002."))
        assertContentEquals(second, later.readBytes())
        assertTrue(later.setLastModified(captured.lastModified() - 10_000L))
        assertContentEquals(live, storage.read(user))
        assertFalse(record.exists())

        record.writeBytes(saved)
        val retry = reopen()
        assertTrue(retry.hasStagedVault())
        assertIs<Outcome.Success<Unit>>(retry.executeReconcileAction(ReconcileAction.Overwrite))
        val backup = File(root, "database/${user.hashCode()}_encrypted_passman.database.bak")
        fun applied(bytes: ByteArray): String {
            val plaintext = format().open(user, bytes, sessionKey)
            return try {
                Json.decodeFromString<List<PasswordEntry>>(plaintext.decodeToString()).single().entryName
            } finally {
                plaintext.fill(0)
            }
        }
        assertContentEquals(live, backup.readBytes())
        assertEquals("second", applied(storage.read(user)))
        assertTrue(retainedVaults().isEmpty())
        assertFalse(retry.hasStagedVault())
        assertTrue(captures().isEmpty())
    }

    @Test
    fun `the inbound slot wins over a failed capture with the same timestamp`() = overwriteWithFreshSlot(0L)

    @Test
    fun `the inbound slot wins even when the failed capture is dated in the future`() = overwriteWithFreshSlot(86_400_000L)

    private fun overwriteWithFreshSlot(offset: Long) = runBlocking<Unit> {
        val format = JvmPortableCmsVaultFormat(JvmPortableVaultRecovery(platform, JvmSecureRandomService()))
        val live = format.seal(user, json(entry("local")), sessionKey)
        storage.create(user, live)
        val record = File(root, "keystore/$user/portable-recovery.pmk")
        val saved = record.readBytes()
        assertTrue(record.delete())
        stageInbound(vaultCipher.encryptVault(json(entry("old")), sessionKey))
        val repo = repository(portableVaultFormat = format)
        assertIs<Outcome.Error>(repo.executeReconcileAction(ReconcileAction.Overwrite))
        val old = captures().single()

        record.writeBytes(saved)
        stageInbound(vaultCipher.encryptVault(json(entry("fresh")), sessionKey))
        val slot = File(root, "database/tmp/${VaultStaging.INBOUND_VAULT}")
        assertTrue(old.setLastModified(slot.lastModified() + offset))
        assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Overwrite))

        val bytes = format.open(user, storage.read(user), sessionKey)
        try {
            assertEquals("fresh", Json.decodeFromString<List<PasswordEntry>>(bytes.decodeToString()).single().entryName)
        } finally {
            bytes.fill(0)
        }
        assertContentEquals(live, File(root, "database/${user.hashCode()}_encrypted_passman.database.bak").readBytes())
        assertFalse(repo.hasStagedVault())
    }

    @Test
    fun `merge orders old names by time then numbered claims by sequence then the slot`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("local")), sessionKey))
        val applied = mutableListOf<String>()
        val files = object : PasswordDatabaseStorage by storage {
            override fun replaceIfUnchanged(
                username: String, expected: ByteArray, replacement: ByteArray, rotateBackup: Boolean,
            ): Boolean {
                val published = storage.replaceIfUnchanged(username, expected, replacement, rotateBackup)
                if (published) applied += entryNames(replacement).single { it != "local" && it !in applied }
                return published
            }
        }
        val repo = repository(files)
        val tmp = File(root, "database/tmp")
        fun put(name: String, row: String, time: Long) {
            val file = File(tmp, name)
            file.writeBytes(vaultCipher.encryptVault(json(entry(row)), sessionKey))
            assertTrue(file.setLastModified(1_700_000_000_000L + time * 10_000L))
        }
        val capture = VaultStaging.RECONCILING_VAULT
        val checking = VaultStaging.CHECKING_PREFIX
        put(VaultStaging.INBOUND_VAULT, "slot", 1)
        put("$capture.0000000000000000009.second", "second", 2)
        put("${checking}0000000000000000008.check", "check", 3)
        put("$capture.0000000000000000007.first", "first", 4)
        put("$capture.000000000000000000x.bad", "malformed", 5)
        put("${checking}old", "old-check", 6)
        put(user.hashCode().toString(), "hash", 7)
        put(capture, "fixed", 8)

        assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Merge))

        assertEquals(listOf("malformed", "old-check", "hash", "fixed", "first", "check", "second", "slot"), applied)
        assertFalse(repo.hasStagedVault())
    }

    @Test
    fun `overlapping checks and a reconcile share the next number without restoring an older slot`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("local")), sessionKey))
        val tmp = File(root, "database/tmp").apply { mkdirs() }
        val slot = File(tmp, VaultStaging.INBOUND_VAULT)
        val capture = VaultStaging.RECONCILING_VAULT
        val checking = VaultStaging.CHECKING_PREFIX
        fun sealed(name: String) = vaultCipher.encryptVault(json(entry(name)), sessionKey)
        fun push() = StagedPush("peer", setOf(1L), slot.length(), slot.lastModified())
        fun paused(gate: CompletableDeferred<Unit>) = VaultReconciler(
            JvmPasswordDatabaseStorage(platform), prefs, vaultCipher, PasswordEntryIdentity(JvmSha256Service()),
            tmp.absolutePath,
            sessionKey = {
                gate.await()
                sessionKey
            },
            legacyKeyHandle = { { rsaPrivate } },
        )
        File(tmp, "$capture.0000000000000000004.old").writeBytes(sealed("old"))
        val a = sealed("a")
        val b = sealed("b")
        val c = sealed("c")
        withTimeout(10_000) {
            val release = CompletableDeferred<Unit>()
            slot.writeBytes(a)
            val first = async(start = CoroutineStart.UNDISPATCHED) {
                paused(release).dropStagedVaultIfRedundant(push())
            }
            assertFalse(slot.exists())
            slot.writeBytes(b)
            val second = async(start = CoroutineStart.UNDISPATCHED) {
                paused(CompletableDeferred()).dropStagedVaultIfRedundant(push())
            }
            assertFalse(slot.exists())
            release.complete(Unit)
            assertFalse(first.await())
            assertFalse(slot.exists())
            second.cancelAndJoin()
            val checks = tmp.listFiles()!!
            assertContentEquals(a, checks.single { it.name.startsWith("${checking}0000000000000000005.") }.readBytes())
            assertContentEquals(b, checks.single { it.name.startsWith("${checking}0000000000000000006.") }.readBytes())

            slot.writeBytes(c)
            val action = async(start = CoroutineStart.UNDISPATCHED) {
                paused(CompletableDeferred()).executeReconcileAction(ReconcileAction.Overwrite)
            }
            assertFalse(slot.exists())
            action.cancelAndJoin()
            assertContentEquals(c, captures().single { it.name.startsWith("$capture.0000000000000000007.") }.readBytes())
        }

        assertIs<Outcome.Success<Unit>>(repository().executeReconcileAction(ReconcileAction.Merge))
        assertEquals(listOf("a", "b", "c", "local", "old"), entryNames(storage.read(user)))
    }

    @Test
    fun `a busy file lock leaves the slot and earlier capture alone`() = runBlocking<Unit> {
        val live = vaultCipher.encryptVault(json(entry("local")), sessionKey)
        storage.create(user, live)
        val earlier = vaultCipher.encryptVault(json(entry("earlier")), sessionKey)
        val fresh = vaultCipher.encryptVault(json(entry("local")), sessionKey)
        stageInbound(fresh)
        val tmp = File(root, "database/tmp")
        val slot = File(tmp, VaultStaging.INBOUND_VAULT)
        val old = File(tmp, VaultStaging.RECONCILING_VAULT).apply { writeBytes(earlier) }
        val reconciler = VaultReconciler(
            storage, prefs, vaultCipher, PasswordEntryIdentity(JvmSha256Service()), tmp.absolutePath,
            sessionKey = { sessionKey }, legacyKeyHandle = { { rsaPrivate } },
        )
        val record = StagedPush("peer", setOf(1L), slot.length(), slot.lastModified())
        FileChannel.open(File(root, "database/vault.lock").toPath(), StandardOpenOption.WRITE).use { channel ->
            val held = channel.lock()
            try {
                assertFalse(reconciler.dropStagedVaultIfRedundant(record))
                assertContentEquals(fresh, slot.readBytes())
                val error = assertIs<Outcome.Error>(reconciler.executeReconcileAction(ReconcileAction.Overwrite))
                assertEquals("Could not lock the vault. Try again.", error.message)
            } finally {
                held.release()
            }
        }
        assertContentEquals(earlier, old.readBytes())
        assertContentEquals(fresh, slot.readBytes())
        assertContentEquals(live, storage.read(user))
    }

    @Test
    fun `merge and overwrite can still save when the volume cannot lock`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("local")), sessionKey))
        val repo = repository()
        val lock = File(root, "database/vault.lock")
        assertTrue(lock.delete())
        assertTrue(lock.mkdir())

        stageInbound(vaultCipher.encryptVault(json(entry("merged")), sessionKey))
        assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Merge))
        val merged = storage.read(user)
        assertEquals(listOf("local", "merged"), entryNames(merged))

        stageInbound(vaultCipher.encryptVault(json(entry("replacement")), sessionKey))
        assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Overwrite))
        assertEquals(listOf("replacement"), entryNames(storage.read(user)))
        assertContentEquals(merged, File(root, "database/${user.hashCode()}_encrypted_passman.database.bak").readBytes())
        assertFalse(repo.hasStagedVault())
    }

    @Test
    fun `the redundancy check can restore or drop the slot when the volume cannot lock`() = runBlocking<Unit> {
        val live = vaultCipher.encryptVault(json(entry("local")), sessionKey)
        storage.create(user, live)
        val lock = File(root, "database/vault.lock")
        assertTrue(lock.delete())
        assertTrue(lock.mkdir())
        val tmp = File(root, "database/tmp")
        val slot = File(tmp, VaultStaging.INBOUND_VAULT)
        val reconciler = VaultReconciler(
            storage, prefs, vaultCipher, PasswordEntryIdentity(JvmSha256Service()), tmp.absolutePath,
            sessionKey = { sessionKey }, legacyKeyHandle = { { rsaPrivate } },
        )
        fun push() = StagedPush("peer", setOf(1L), slot.length(), slot.lastModified())
        val different = vaultCipher.encryptVault(json(entry("peer")), sessionKey)
        stageInbound(different)
        assertFalse(reconciler.dropStagedVaultIfRedundant(push()))
        assertContentEquals(different, slot.readBytes())

        stageInbound(live)
        assertTrue(reconciler.dropStagedVaultIfRedundant(push()))
        assertFalse(reconciler.hasStagedVault())
        assertContentEquals(live, storage.read(user))
    }

    @Test
    fun `overwrite orders unnumbered captures by time and breaks ties by name`() = runBlocking<Unit> {
        val repo = repository()
        storage.create(user, vaultCipher.encryptVault(json(entry("local")), sessionKey))
        val tmp = File(root, "database/tmp")
        val fixed = File(tmp, VaultStaging.RECONCILING_VAULT)
        val other = File(tmp, "${VaultStaging.RECONCILING_VAULT}.other")
        val backup = File(root, "database/${user.hashCode()}_encrypted_passman.database.bak")
        for (order in listOf("forward", "reverse", "tied")) {
            fixed.writeBytes(vaultCipher.encryptVault(json(entry("fixed")), sessionKey))
            other.writeBytes(vaultCipher.encryptVault(json(entry("other")), sessionKey))
            val listed = tmp.listFiles()!!
            val first = when (order) {
                "forward" -> listed.first()
                "reverse" -> listed.last()
                else -> fixed
            }
            val last = listed.single { it != first }
            assertTrue(first.setLastModified(1_700_000_000_000L))
            assertTrue(last.setLastModified(if (order == "tied") first.lastModified() else 1_700_000_010_000L))
            val live = storage.read(user)
            val later = entryNames(last.readBytes())
            assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Overwrite))
            assertContentEquals(live, backup.readBytes())
            assertEquals(later, entryNames(storage.read(user)))
            assertTrue(tmp.listFiles()!!.isEmpty())
        }
    }

    @Test
    fun `overwrite replaces the original RSA vault once and discards the older readable capture`() = runBlocking<Unit> {
        val writer = LegacyVaultWriter(root, user)
        writer.install(2, sessionKey)
        val live = writer.seal(json(entry("local")))
        storage.create(user, live)
        val format = JvmPortableCmsVaultFormat(JvmPortableVaultRecovery(platform, JvmSecureRandomService()))
        val repo = repository(portableVaultFormat = format)
        stageCaptures(
            vaultCipher.encryptVault(json(entry("first")), sessionKey),
            vaultCipher.encryptVault(json(entry("second")), sessionKey),
        )

        assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Overwrite))

        val plain = format.open(user, storage.read(user), sessionKey)
        try {
            assertEquals("second", Json.decodeFromString<List<PasswordEntry>>(plain.decodeToString()).single().entryName)
        } finally {
            plain.fill(0)
        }
        assertContentEquals(live, File(root, "database/${user.hashCode()}_encrypted_passman.database.bak").readBytes())
        assertContentEquals(live, retainedVaults().single().readBytes())
        assertTrue(captures().isEmpty())
        assertFalse(repo.hasStagedVault())
    }

    @Test
    fun `an unreadable older capture stays after the newest is applied`() = unreadableCapture(newest = false)

    @Test
    fun `an unreadable newest capture stays and the older one is applied`() = unreadableCapture(newest = true)

    @Test
    fun `a partial merge refreshes the list and reports the unreadable capture`() =
        unreadableCapture(newest = true, action = ReconcileAction.Merge)

    private fun unreadableCapture(newest: Boolean, action: ReconcileAction = ReconcileAction.Overwrite) = runBlocking<Unit> {
        val repo = repository()
        val events = RecordingPasswordEvents()
        val execute = ExecuteReconcileAction(repo, events)
        val live = vaultCipher.encryptVault(json(entry("local")), sessionKey)
        storage.create(user, live)
        val damaged = byteArrayOf(9, 8, 7)
        val readable = vaultCipher.encryptVault(json(entry("peer")), sessionKey)
        if (newest) stageCaptures(readable, damaged) else stageCaptures(damaged, readable)
        val failed = captures().single { it.readBytes().contentEquals(damaged) }

        val error = assertIs<Outcome.Error>(execute(action))

        val message = if (newest && action == ReconcileAction.Overwrite) {
            "Your vault was replaced by an older received vault. The newest one could not be opened and was kept."
        } else {
            "Your vault was updated. 1 received vault could not be opened and was kept."
        }
        assertEquals(message, error.message)
        assertEquals(listOf<PasswordEvent>(PasswordEvent.Updated), events.recorded)
        val expected = if (action == ReconcileAction.Merge) listOf("local", "peer") else listOf("peer")
        assertEquals(expected, entryNames(storage.read(user)))
        assertContentEquals(live, File(root, "database/${user.hashCode()}_encrypted_passman.database.bak").readBytes())
        assertEquals(listOf(failed), captures())
        assertContentEquals(damaged, failed.readBytes())
        assertTrue(repo.hasStagedVault())
        assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Delete))
        assertFalse(failed.exists())
    }

    @Test
    fun `overwrite says when the newest vault was empty and an older one was used`() = runBlocking<Unit> {
        val events = RecordingPasswordEvents()
        val execute = ExecuteReconcileAction(repository(), events)
        storage.create(user, vaultCipher.encryptVault(json(entry("local")), sessionKey))
        val empty = vaultCipher.encryptVault(ByteArray(0), sessionKey)
        stageCaptures(vaultCipher.encryptVault(json(entry("older")), sessionKey), empty)

        val error = assertIs<Outcome.Error>(execute(ReconcileAction.Overwrite))

        assertEquals(
            "Your vault was replaced by an older received vault. The newest one was empty and was kept.",
            error.message,
        )
        assertEquals(listOf<PasswordEvent>(PasswordEvent.Updated), events.recorded)
        assertEquals(listOf("older"), entryNames(storage.read(user)))
        assertContentEquals(empty, captures().single().readBytes())
    }

    @Test
    fun `overwrite distinguishes an empty older file from an unreadable newest vault`() = runBlocking<Unit> {
        val repo = repository()
        storage.create(user, vaultCipher.encryptVault(json(entry("local")), sessionKey))
        stageCaptures(ByteArray(0), vaultCipher.encryptVault(json(entry("middle")), sessionKey))
        val damaged = byteArrayOf(9, 8, 7)
        stageInbound(damaged)

        val error = assertIs<Outcome.Error>(repo.executeReconcileAction(ReconcileAction.Overwrite))

        assertEquals(
            "Your vault was replaced by an older received vault. The newest one could not be opened and was kept. " +
                "1 received vault was empty and was kept.",
            error.message,
        )
        assertEquals(listOf("middle"), entryNames(storage.read(user)))
        assertEquals(2, captures().size)
        assertTrue(captures().any { it.length() == 0L })
        assertContentEquals(damaged, captures().single { it.length() > 0L }.readBytes())
    }

    @Test
    fun `a partial merge counts every unreadable capture and sends one update`() = runBlocking<Unit> {
        val events = RecordingPasswordEvents()
        val execute = ExecuteReconcileAction(repository(), events)
        storage.create(user, vaultCipher.encryptVault(json(entry("local")), sessionKey))
        stageCaptures(byteArrayOf(1), byteArrayOf(2))
        stageInbound(vaultCipher.encryptVault(json(entry("peer")), sessionKey))

        val error = assertIs<Outcome.Error>(execute(ReconcileAction.Merge))

        assertEquals("Your vault was updated. 2 received vaults could not be opened and were kept.", error.message)
        assertEquals(listOf<PasswordEvent>(PasswordEvent.Updated), events.recorded)
        assertEquals(listOf("local", "peer"), entryNames(storage.read(user)))
        assertEquals(2, captures().size)
    }

    @Test
    fun `overwrite reports using an older vault when the newest cannot be captured`() = runBlocking<Unit> {
        val live = vaultCipher.encryptVault(json(entry("local")), sessionKey)
        storage.create(user, live)
        val newest = vaultCipher.encryptVault(json(entry("newest")), sessionKey)
        stageInbound(newest)
        val tmp = File(root, "database/tmp")
        val older = File(tmp, VaultStaging.RECONCILING_VAULT)
        older.writeBytes(vaultCipher.encryptVault(json(entry("older")), sessionKey))
        val reconciler = VaultReconciler(
            storage, prefs, vaultCipher, PasswordEntryIdentity(JvmSha256Service()), tmp.absolutePath,
            sessionKey = { sessionKey }, legacyKeyHandle = { { rsaPrivate } },
            capture = { staged ->
                if (staged.name == VaultStaging.INBOUND_VAULT) Files.move(staged.toPath(), older.toPath())
                VaultStaging.capture(staged)
            },
        )

        val error = assertIs<Outcome.Error>(reconciler.executeReconcileAction(ReconcileAction.Overwrite))

        assertEquals(
            "Your vault was replaced by an older received vault. The newest one could not be applied and was kept.",
            error.message,
        )
        assertEquals(listOf("older"), entryNames(storage.read(user)))
        assertContentEquals(live, File(root, "database/${user.hashCode()}_encrypted_passman.database.bak").readBytes())
        assertContentEquals(newest, File(tmp, VaultStaging.INBOUND_VAULT).readBytes())
        assertFalse(older.exists())
    }

    @Test
    fun `overwrite treats the next capture as newest when the slot disappears before rename`() = runBlocking<Unit> {
        storage.create(user, vaultCipher.encryptVault(json(entry("local")), sessionKey))
        stageInbound(vaultCipher.encryptVault(json(entry("gone")), sessionKey))
        val damaged = byteArrayOf(9, 8, 7)
        stageCaptures(vaultCipher.encryptVault(json(entry("older")), sessionKey), damaged)
        val tmp = File(root, "database/tmp")
        val reconciler = VaultReconciler(
            storage, prefs, vaultCipher, PasswordEntryIdentity(JvmSha256Service()), tmp.absolutePath,
            sessionKey = { sessionKey }, legacyKeyHandle = { { rsaPrivate } },
            capture = { staged ->
                if (staged.name == VaultStaging.INBOUND_VAULT) Files.delete(staged.toPath())
                VaultStaging.capture(staged)
            },
        )

        val error = assertIs<Outcome.Error>(reconciler.executeReconcileAction(ReconcileAction.Overwrite))

        assertEquals(
            "Your vault was replaced by an older received vault. The newest one could not be opened and was kept.",
            error.message,
        )
        assertEquals(listOf("older"), entryNames(storage.read(user)))
        assertFalse(File(tmp, VaultStaging.INBOUND_VAULT).exists())
        assertContentEquals(damaged, captures().single().readBytes())
    }

    @Test
    fun `opening the newest capture cannot supersede the older one until publication succeeds`() = runBlocking<Unit> {
        val live = vaultCipher.encryptVault(json(entry("local")), sessionKey)
        storage.create(user, live)
        var attempts = 0
        val busy = object : PasswordDatabaseStorage by storage {
            override fun replaceIfUnchanged(
                username: String, expected: ByteArray, replacement: ByteArray, rotateBackup: Boolean,
            ): Boolean {
                if (++attempts <= 3) return false
                return storage.replaceIfUnchanged(username, expected, replacement, rotateBackup)
            }
        }
        val repo = repository(busy)
        val newer = vaultCipher.encryptVault(json(entry("newer")), sessionKey)
        stageCaptures(vaultCipher.encryptVault(json(entry("older")), sessionKey), newer)

        val events = RecordingPasswordEvents()
        val execute = ExecuteReconcileAction(repo, events)
        val error = assertIs<Outcome.Error>(execute(ReconcileAction.Overwrite))

        assertEquals(
            "Your vault was replaced by an older received vault. The newest one could not be applied and was kept.",
            error.message,
        )
        assertEquals(listOf<PasswordEvent>(PasswordEvent.Updated), events.recorded)
        assertEquals(listOf("older"), entryNames(storage.read(user)))
        assertContentEquals(live, File(root, "database/${user.hashCode()}_encrypted_passman.database.bak").readBytes())
        assertContentEquals(newer, captures().single().readBytes())
    }

    @Test
    fun `merge applies both captures oldest first and keeps the first value on a tie`() = runBlocking<Unit> {
        val repo = repository()
        storage.create(user, vaultCipher.encryptVault(json(entry("local")), sessionKey))
        stageCaptures(
            vaultCipher.encryptVault(json(entry("first"), entry("shared", password = "earlier")), sessionKey),
            vaultCipher.encryptVault(json(entry("second"), entry("shared", password = "later")), sessionKey),
        )

        assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Merge))

        val rows = storedEntries()
        assertEquals(listOf("first", "local", "second", "shared"), rows.map { it.entryName })
        assertEquals("earlier", rows.single { it.entryName == "shared" }.password)
        assertTrue(captures().isEmpty())
        assertFalse(repo.hasStagedVault())
    }

    @Test
    fun `concurrent overwrites publish once and preserve the original backup`() = overlappingActions(cancelFirst = false)

    @Test
    fun `cancelling an overwrite lets a waiting merge apply its capture`() = overlappingActions(cancelFirst = true)

    private fun overlappingActions(cancelFirst: Boolean) = runBlocking<Unit> {
        val live = vaultCipher.encryptVault(json(entry("local")), sessionKey)
        storage.create(user, live)
        stageInbound(vaultCipher.encryptVault(json(entry("peer")), sessionKey))
        var publications = 0
        val files = object : PasswordDatabaseStorage by storage {
            override fun replaceIfUnchanged(
                username: String, expected: ByteArray, replacement: ByteArray, rotateBackup: Boolean,
            ): Boolean {
                val replaced = storage.replaceIfUnchanged(username, expected, replacement, rotateBackup)
                if (replaced) publications++
                return replaced
            }
        }
        val release = CompletableDeferred<Unit>()
        var pause = true
        val reconciler = VaultReconciler(
            files, prefs, vaultCipher, PasswordEntryIdentity(JvmSha256Service()), File(root, "database/tmp").absolutePath,
            sessionKey = {
                if (pause) {
                    pause = false
                    release.await()
                }
                sessionKey
            },
            legacyKeyHandle = { { rsaPrivate } },
        )

        withTimeout(10_000) {
            val first = async(start = CoroutineStart.UNDISPATCHED) {
                reconciler.executeReconcileAction(ReconcileAction.Overwrite)
            }
            assertEquals(1, captures().size)
            val second = async(start = CoroutineStart.UNDISPATCHED) {
                reconciler.executeReconcileAction(if (cancelFirst) ReconcileAction.Merge else ReconcileAction.Overwrite)
            }
            assertFalse(second.isCompleted)
            assertEquals(0, publications)
            if (cancelFirst) {
                first.cancelAndJoin()
            } else {
                release.complete(Unit)
                assertIs<Outcome.Success<Unit>>(first.await())
            }
            assertIs<Outcome.Success<Unit>>(second.await())
        }

        assertEquals(1, publications)
        val expected = if (cancelFirst) listOf("local", "peer") else listOf("peer")
        assertEquals(expected, entryNames(storage.read(user)))
        assertContentEquals(live, File(root, "database/${user.hashCode()}_encrypted_passman.database.bak").readBytes())
        assertFalse(reconciler.hasStagedVault())
    }

    private fun stageCaptures(older: ByteArray, newer: ByteArray) {
        val tmp = File(root, "database/tmp")
        val first = File(tmp, "${VaultStaging.RECONCILING_VAULT}.z")
        val second = File(tmp, "${VaultStaging.RECONCILING_VAULT}.a")
        first.writeBytes(older)
        second.writeBytes(newer)
        assertTrue(first.setLastModified(1_700_000_000_000L))
        assertTrue(second.setLastModified(1_700_000_010_000L))
    }

    private fun retainedVaults(): List<File> =
        File(root, "database").listFiles()!!.filter { ".premigration." in it.name || ".unreadable." in it.name }

    @Test
    fun reconcileRefusesASealThatOpensToDifferentEntries() = runBlocking<Unit> {
        val format = JvmPortableCmsVaultFormat(JvmPortableVaultRecovery(platform, JvmSecureRandomService()))
        val live = format.seal(user, json(entry("local")), sessionKey)
        storage.create(user, live)
        val wrong = object : PortableVaultFormat by format {
            override fun seal(username: String, plaintext: ByteArray, sessionKey: VaultSessionKey): ByteArray =
                format.seal(username, json(entry("wrong")), sessionKey)
        }
        stageInbound(vaultCipher.encryptVault(json(entry("peer")), sessionKey))
        val repo = repository(portableVaultFormat = wrong)
        for (action in listOf(ReconcileAction.Merge, ReconcileAction.Overwrite)) {
            assertIs<Outcome.Error>(repo.executeReconcileAction(action))
            assertContentEquals(live, storage.read(user))
        }
    }

    @Test
    fun mergingASuiteFiveImportIntoPortableStorageRequiresTheOriginalCopy() = runBlocking<Unit> {
        val format = JvmPortableCmsVaultFormat(JvmPortableVaultRecovery(platform, JvmSecureRandomService()))
        val live = vaultCipher.encryptVault(json(entry("local")), sessionKey)
        storage.create(user, live)
        stageInbound(vaultCipher.encryptVault(json(entry("peer")), sessionKey))
        val blocked = repository(FailingRetentionStorage(storage), format)
        assertIs<Outcome.Error>(blocked.executeReconcileAction(ReconcileAction.Merge))
        assertContentEquals(live, storage.read(user))
        val repo = repository(portableVaultFormat = format)
        assertIs<Outcome.Success<Unit>>(repo.executeReconcileAction(ReconcileAction.Merge))
        assertContentEquals(live, File(root, "database/${user.hashCode()}_encrypted_passman.database.premigration.v2").readBytes())
        assertEquals(VaultKind.Current, format.kind(storage.read(user)))
    }

    private fun repository(
        storage: PasswordDatabaseStorage = this.storage,
        portableVaultFormat: PortableVaultFormat? = null,
    ) = FileTransferRepository(
        platform = platform,
        coroutineScopeFacade = ImmediateScopeFacade(),
        coroutinesContextFacade = UnconfinedFacade,
        transferEventPersistence = NoopTransferEvents,
        passwordEventPersistence = NoopPasswordEvents,
        passwordDatabaseStorage = storage,
        pgpEventPersistence = NoopPgpEvents,
        keystoreEventPersistence = NoopKeystoreEvents,
        userPreferences = prefs,
        ipAddressProvider = NoIpAddress,
        syncTlsProvider = SyncTlsProvider(userPreferences = prefs, trustedDevices = NoTrustedDevices),
        hybridKeyManager = HybridKeyManager(platform, recorder, prefs, NoTrustedDevices),
        mlDsaKeyManager = MlDsaKeyManager(platform, recorder, prefs, NoTrustedDevices),
        vaultCipher = vaultCipher,
        portableVaultFormat = portableVaultFormat,
        entryIdentity = PasswordEntryIdentity(JvmSha256Service()),
        qrPairingSession = unarmedQrPairingSession(),
    )

    /** The receiver-hash name used by older builds. */
    private fun stage(bytes: ByteArray) {
        File(root, "database/tmp").mkdirs()
        File(root, "database/tmp/${user.hashCode()}").writeBytes(bytes)
    }

    private fun captures(): List<File> =
        File(root, "database/tmp").listFiles()!!.filter { it.name.startsWith("${VaultStaging.RECONCILING_VAULT}.") }

    /** Where the receive handler actually puts an inbound password database — see [VaultStaging]. */
    private fun stageInbound(bytes: ByteArray) {
        File(root, "database/tmp").mkdirs()
        File(root, "database/tmp/${VaultStaging.INBOUND_VAULT}").writeBytes(bytes)
    }

    /**
     * Saves an entry in the gap between the reconcile's read and its publish, once.
     *
     * Hooked on `read` rather than driven from another thread because that is the deterministic form
     * of the same race: whatever the reconcile is about to compute from is already stale by the time
     * it has it. Only the first read interferes, so the retry sees a settled vault and can finish.
     */
    private class InterferingStorage(
        private val delegate: PasswordDatabaseStorage,
        private val onFirstRead: () -> Unit,
    ) : PasswordDatabaseStorage by delegate {
        private var interfered = false

        override fun read(username: String): ByteArray {
            val bytes = delegate.read(username)
            if (!interfered) {
                interfered = true
                onFirstRead()
            }
            return bytes
        }
    }

    /**
     * A real wall-clock reading: tombstone expiry is measured against `Clock.System.now()`, so a
     * fixture tombstone needs a plausible epoch timestamp rather than the `1_000L`-style values the
     * rest of this file uses for `dateCreated`.
     */
    private val realNow = Clock.System.now().toEpochMilliseconds()

    /** This row as a device that deleted it would have written it — built by hand, not via the SUT. */
    private fun PasswordEntry.tombstonedAt(at: Long) =
        copy(activity = activity + EntryActivity(at, EntryActivity.KIND_DELETED))

    private fun entry(
        name: String,
        username: String = "u",
        password: String = "p",
        dateCreated: Long = 1_000L,
    ) = PasswordEntry(
        id = "1",
        dateCreated = dateCreated,
        entryName = name,
        password = password,
        website = "w",
        username = username,
        notes = "n",
    )

    /**
     * `encodeDefaults` is off by default, so `uuid = ""` is simply absent from the JSON — which is
     * exactly what a vault written before the field looks like.
     */
    private fun json(vararg entries: PasswordEntry): ByteArray =
        Json.encodeToString(entries.toList()).encodeToByteArray()

    private fun storedEntries(): List<PasswordEntry> =
        Json.decodeFromString(
            vaultCipher.decryptVault(storage.read(user), sessionKey) { rsaPrivate }.plaintext.decodeToString(),
        )

    private fun entryNames(vault: ByteArray): List<String> =
        Json.decodeFromString<List<PasswordEntry>>(
            vaultCipher.decryptVault(vault, sessionKey) { rsaPrivate }.plaintext.decodeToString(),
        ).map { it.entryName }

    private fun isSuiteFive(bytes: ByteArray): Boolean =
        bytes.size > 5 && bytes.copyOfRange(0, 4).contentEquals("PMNV".encodeToByteArray()) && bytes[5] == 5.toByte()

    // ---------------------------------------------------------------- fakes

    /** Real storage that cannot write the one-generation downgrade copy. */
    private class FailingRetentionStorage(private val delegate: PasswordDatabaseStorage) :
        PasswordDatabaseStorage by delegate {
        override fun retainPreMigration(username: String, ciphertext: ByteArray, copy: VaultCopy): String? =
            throw java.io.IOException("simulated retention failure")
    }

    private class RecordingCryptoService(private val delegate: CryptoService) : CryptoService {
        var encryptCalls = 0
            private set
        var decryptCalls = 0
            private set

        override fun encryptBytes(plain: ByteArray, publicKey: CryptoKey): ByteArray {
            encryptCalls++
            return delegate.encryptBytes(plain, publicKey)
        }

        override fun decryptBytes(cipher: ByteArray, privateKey: CryptoKey): ByteArray {
            decryptCalls++
            return delegate.decryptBytes(cipher, privateKey)
        }

        fun reset() {
            encryptCalls = 0
            decryptCalls = 0
        }
    }

    private class ImmediateScopeFacade : CoroutineScopeFacade {
        override val globalScope = CoroutineScope(Dispatchers.Unconfined + SupervisorJob())
        override var transferScope = CoroutineScope(Dispatchers.Unconfined + SupervisorJob())
    }

    private object NoopTransferEvents : TransferEventPersistence {
        override fun events(): Flow<TransferEvent> = emptyFlow()
        override suspend fun update(event: TransferEvent) = Unit
    }

    private class RecordingPasswordEvents : PasswordEventPersistence by NoopPasswordEvents {
        val recorded = mutableListOf<PasswordEvent>()

        override suspend fun update(event: PasswordEvent) {
            recorded += event
        }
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

    private object NoIpAddress : IpAddressProvider {
        override suspend fun getLocalIpAddress(): String = "127.0.0.1"

        override suspend fun getLocalAddressCandidates(): List<LocalAddress> = emptyList()
    }

    private object NoTrustedDevices : TrustedDevicesRepository {
        override fun observeAll(): Flow<List<TrustedDevice>> = emptyFlow()
        override suspend fun getAll(): List<TrustedDevice> = emptyList()
        override suspend fun add(device: TrustedDevice, expectedOwner: PairingOwner) = true
        override suspend fun remove(name: String) = Unit
        override suspend fun getByHost(host: String): TrustedDevice? = null
        override suspend fun updateLastSync(name: String, host: String, timestampMs: Long) = Unit
        override suspend fun updateHost(name: String, host: String) = Unit
        override suspend fun updateAllowedOps(name: String, allowedOps: Set<String>) = Unit
        override suspend fun markSignedHybridPairingsForReverification() = Unit
    }

    private class FakePreferences : UserPreferences {
        override suspend fun getUser(): AppUser = AppUser.LoggedIn("alice", Password("h", "s"))
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId(): String = "transfer-vault-format-test"
        override suspend fun clear() = Unit
    }

    private object UnconfinedFacade : CoroutinesContextFacade {
        override val io: CoroutineContext = Dispatchers.Unconfined
        override val main: CoroutineContext = Dispatchers.Unconfined
        override val default: CoroutineContext = Dispatchers.Unconfined
        override val unconfined: CoroutineContext = Dispatchers.Unconfined
        override val errorHandler: CoroutineContext = Dispatchers.Unconfined
    }
}
