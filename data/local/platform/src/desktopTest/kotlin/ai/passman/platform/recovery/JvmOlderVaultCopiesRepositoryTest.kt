package ai.passman.platform.recovery

import ai.passman.crypto.CryptoKey
import ai.passman.crypto.JvmCryptoService
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.domain.base.defaultContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.password.model.EntryActivity
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.settings.ListOlderVaultCopies
import ai.passman.domain.settings.ObserveVaultMessages
import ai.passman.domain.settings.RemoveOlderVaultCopies
import ai.passman.domain.settings.model.OlderVaultCopies
import ai.passman.domain.settings.model.OlderVaultCopy
import ai.passman.domain.settings.model.OlderVaultCopyStatus
import ai.passman.domain.settings.model.OlderVaultFormat
import ai.passman.domain.settings.model.ReconcileAction
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.platform.crypto.JvmSha256Service
import ai.passman.platform.repository.PasswordEntryIdentity
import ai.passman.platform.repository.VaultReconciler
import ai.passman.platform.repository.VaultStaging
import ai.passman.platform.repository.tombstoned
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.storage.VaultCopy
import ai.passman.platform.vault.CmsKekVaultCodec
import ai.passman.platform.vault.JvmPortableCmsVaultFormat
import ai.passman.platform.vault.LegacyVaultWriter
import ai.passman.repo.Platform
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY_HANDLE
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.security.KeyPairGenerator
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.dsl.module

private const val EXPECTED_RSA_OPEN_FAILURE =
    "The current vault could not be opened. Open your password list to try again. All copies were kept."

class JvmOlderVaultCopiesRepositoryTest {
    private val root = Files.createTempDirectory("older-vault-copies").toFile()
    private val platform = object : Platform() {
        override fun getLocalPath() = root.absolutePath
    }
    private val user = "Aa1"
    private val preferences = Preferences(user)
    private val storage = JvmPasswordDatabaseStorage(platform)
    private val recovery = JvmPortableVaultRecovery(platform, JvmSecureRandomService())
    private val format = JvmPortableCmsVaultFormat(recovery)
    private val cipher = PasswordVaultCipher()
    private val session = VaultSession()
    private val key = cipher.createSession("login").sessionKey
    private val identity by lazy { KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair() }
    private val identityForMerge = PasswordEntryIdentity(JvmSha256Service())
    private val repository = JvmOlderVaultCopiesRepository(
        preferences, recovery, storage, cipher, defaultContextFacade(), identityForMerge,
    )
    private val list = ListOlderVaultCopies(repository)
    private val vaultMessages = ObserveVaultMessages()
    private val remove = RemoveOlderVaultCopies(repository, vaultMessages)
    private val live = File(root, "database/${user.hashCode()}_encrypted_passman.database")
    private val backup = File(live.path + ".bak")
    private val entries = "[]".encodeToByteArray()

    @BeforeTest
    fun setUp() {
        session.bind(key)
        startKoin {
            modules(module {
                scope(named("sessionScope")) {
                    scoped(named(VAULT_SESSION_HANDLE)) { session }
                    scoped(named(PRIVATE_DECRYPTION_KEY_HANDLE)) { CryptoKey(identity.private) }
                }
            })
        }
    }

    @AfterTest
    fun tearDown() {
        session.destroy()
        stopKoin()
        root.deleteRecursively()
    }

    private fun createLive() = format.seal(user, entries, key).also { storage.create(user, it) }

    private fun retain(bytes: ByteArray, copy: VaultCopy = VaultCopy.V2): File =
        File(live.parentFile, assertNotNull(storage.retainPreMigration(user, bytes, copy)))

    private suspend fun review() = assertIs<Outcome.Success<OlderVaultCopies>>(list()).value

    private suspend fun confirm(review: OlderVaultCopies, chosen: Set<String> = emptySet()) =
        assertIs<Outcome.Success<List<OlderVaultCopy>>>(remove(review, chosen)).value.associateBy { it.name }

    private val mail = PasswordEntry(
        id = "1",
        entryName = "private-site",
        username = "private-login",
        password = "private-password",
        website = "",
        notes = "",
        dateCreated = 1,
        uuid = "mail-id",
    )
    private val bank = mail.copy(id = "2", entryName = "bank", uuid = "bank-id")

    private fun json(vararg rows: PasswordEntry) = Json.encodeToString(rows.toList()).encodeToByteArray()

    private fun writeLive(vararg rows: PasswordEntry) {
        storage.write(user, format.seal(user, json(*rows), key))
    }

    private fun keep(vararg rows: PasswordEntry) =
        retain(cipher.encryptVault(json(*rows), key), VaultCopy.Unreadable)

    @Test
    fun `review shows file dates and counts without exposing rows or counting renumbering as loss`() = runTest {
        writeLive(mail)
        val same = keep(mail.copy(id = "9"))
        val extra = keep(mail, bank)
        assertTrue(extra.setLastModified(1_700_000_000_000L))
        val review = review()
        val byName = review.files.associateBy { it.name }
        assertEquals(1, byName[same.name]?.entryCount)
        assertEquals(0, byName[same.name]?.extraEntryCount)
        assertEquals(extra.lastModified(), byName[extra.name]?.modifiedAtMs)
        assertEquals(2, byName[extra.name]?.entryCount)
        assertEquals(1, byName[extra.name]?.extraEntryCount)
        for (secret in listOf(mail.entryName, mail.username, mail.password)) {
            assertFalse(secret in review.files.toString())
        }
        assertEquals(OlderVaultCopyStatus.Removed, confirm(review, setOf(extra.name))[extra.name]?.status)
    }

    @Test
    fun `a winning live deletion covers the old entry and deletion markers in a copy are not entries`() = runTest {
        writeLive(mail, bank.tombstoned(5))
        val copy = keep(mail.tombstoned(4), bank)
        val deleted = keep(bank.copy(dateCreated = 9, password = "other"))
        val review = review()
        val item = review.files.single { it.name == copy.name }
        assertEquals(1, item.entryCount)
        assertEquals(0, item.extraEntryCount)
        assertEquals(OlderVaultCopyStatus.Ready, item.status)
        val results = confirm(review)
        for (file in listOf(copy, deleted)) {
            assertEquals(OlderVaultCopyStatus.Removed, results[file.name]?.status)
            assertFalse(file.exists())
        }
    }

    @Test
    fun `a deletion still covers a later edit of the only live row with that UUID`() = runTest {
        writeLive(mail.copy(dateCreated = 2).tombstoned(3))
        val file = keep(mail.copy(dateCreated = 5, password = "edited"))
        val review = review()
        val item = review.files.single()
        assertEquals(0, item.extraEntryCount)
        assertEquals(OlderVaultCopyStatus.Ready, item.status)
        assertEquals(OlderVaultCopyStatus.Removed, confirm(review)[file.name]?.status)
        assertFalse(file.exists())
    }

    @Test
    fun `one deleted row covers only one of two different rows with the same UUID`() = runTest {
        writeLive(mail.copy(dateCreated = 2).tombstoned(3))
        val first = mail.copy(dateCreated = 5, password = "first")
        val file = keep(first, first.copy(id = "2", password = "second"))
        val review = review()
        val item = review.files.single()
        assertEquals(2, item.entryCount)
        assertEquals(1, item.extraEntryCount)
        assertEquals(OlderVaultCopyStatus.HasOwnEntries, item.status)
        assertEquals(OlderVaultCopyStatus.Kept, confirm(review)[file.name]?.status)
        assertTrue(file.exists())
    }

    @Test
    fun `a deleted twin cannot cover a newer password for the surviving row`() = runTest {
        val a = mail.copy(uuid = "", dateCreated = 2, createdAt = 1)
        val b = a.copy(id = "2", password = "surviving", dateCreated = 5)
        writeLive(b, a.tombstoned(7))
        val edit = b.copy(password = "edited", dateCreated = 9)
        val newer = keep(edit)
        val both = keep(b, edit)
        val original = newer.readBytes()
        val matching = keep(a)
        val review = review()
        val item = review.files.single { it.name == newer.name }
        assertEquals(1, item.extraEntryCount)
        assertEquals(OlderVaultCopyStatus.HasOwnEntries, item.status)
        assertEquals(OlderVaultCopyStatus.Ready, review.files.single { it.name == matching.name }.status)
        assertEquals(1, review.files.single { it.name == both.name }.extraEntryCount)
        val results = confirm(review)
        assertEquals(OlderVaultCopyStatus.Kept, results[newer.name]?.status)
        assertTrue(both.exists())
        assertContentEquals(original, newer.readBytes())
        assertFalse(matching.exists())
    }

    @Test
    fun `a copy without UUIDs matches the identities that Merge derives on either side`() = runTest {
        val old = mail.copy(uuid = "")
        val stable = identityForMerge.stabilize(listOf(old)).single()
        writeLive(stable)
        val file = keep(old.copy(id = "5"))
        assertEquals(0, review().files.single().extraEntryCount)
        writeLive(old)
        val other = keep(stable.copy(id = "6"))
        val items = review().files.associateBy { it.name }
        assertEquals(0, items[other.name]?.extraEntryCount)
        assertEquals(0, items[file.name]?.extraEntryCount)
    }

    @Test
    fun `both empty copy formats have zero entries and unreadable copies have no counts`() = runTest {
        createLive()
        val zero = retain(cipher.encryptVault(ByteArray(0), key))
        val empty = keep()
        val broken = retain(byteArrayOf(1, 2, 3), VaultCopy.Unreadable)
        val items = review().files.associateBy { it.name }
        for (file in listOf(zero, empty)) {
            assertEquals(0, items[file.name]?.entryCount)
            assertEquals(0, items[file.name]?.extraEntryCount)
        }
        val unreadable = assertNotNull(items[broken.name])
        assertEquals(broken.lastModified(), unreadable.modifiedAtMs)
        assertNull(unreadable.entryCount)
        assertNull(unreadable.extraEntryCount)
    }

    @Test
    fun `a copy is kept if an entry disappeared from the live vault after review`() = runTest {
        writeLive(mail, bank)
        val file = keep(mail, bank)
        val bytes = file.readBytes()
        val review = review()
        writeLive(mail)
        val result = assertNotNull(confirm(review)[file.name])
        assertEquals(OlderVaultCopyStatus.Changed, result.status)
        assertContentEquals(bytes, file.readBytes())
        assertEquals(1, result.extraEntryCount)
    }

    @Test
    fun `no copies needs neither a recovery record nor a current vault nor a working lock`() = runTest {
        assertTrue(File(root, "database/vault.lock").mkdir())
        val empty = review()
        assertEquals(user, empty.username)
        assertTrue(empty.files.isEmpty())
        assertFalse(live.exists())
        assertFalse(File(root, "keystore/$user/portable-recovery.pmk").exists())
    }

    @Test
    fun `a linked vault directory cannot authorize removal`() = runTest {
        createLive()
        val file = keep(mail)
        val directory = live.parentFile
        val moved = File(root, "moved")
        assertTrue(directory.renameTo(moved))
        Files.createSymbolicLink(directory.toPath(), moved.toPath())
        try {
            assertEquals(
                "This storage does not allow safe removal. All copies were kept.",
                assertIs<Outcome.Error>(list()).message,
            )
            assertTrue(file.exists())
        } finally {
            Files.delete(directory.toPath())
        }
    }

    @Test
    fun `a newer password needs its own consent even beside another explicitly chosen copy`() = runTest {
        writeLive(mail)
        val newer = keep(mail.copy(password = "other-password", dateCreated = 2))
        val extra = keep(bank)
        val same = keep(mail)
        val review = review()
        val item = review.files.single { it.name == newer.name }
        assertEquals(OlderVaultCopyStatus.HasOwnEntries, item.status)
        assertEquals(1, item.extraEntryCount)
        val result = confirm(review, setOf(extra.name))
        assertEquals(OlderVaultCopyStatus.Kept, result[newer.name]?.status)
        assertTrue(newer.exists())
        assertFalse(extra.exists())
        assertFalse(same.exists())
    }

    @Test
    fun `a hand edited password tied on time survives Overwrite and recovery of its P12`() = runTest {
        val writer = LegacyVaultWriter(root, user)
        writer.install(1, key)
        val edited = writer.seal(json(mail.copy(password = "hand-edited")))
        storage.create(user, edited)
        val redundant = keep(mail.copy(id = "9"))
        assertEquals("Open your password list first.", assertIs<Outcome.Error>(list()).message)
        val saved = File(root, "saved.p12")
        assertTrue(writer.p12.renameTo(saved))
        assertEquals(EXPECTED_RSA_OPEN_FAILURE, assertIs<Outcome.Error>(list()).message)
        overwriteWith(mail)
        assertTrue(saved.renameTo(writer.p12))
        val review = review()
        val restored = review.files.single { it.format == OlderVaultFormat.PortableRsa }
        assertTrue(".unreadable." in restored.name)
        assertEquals(OlderVaultCopyStatus.HasOwnEntries, restored.status)
        assertEquals(1, restored.extraEntryCount)
        assertEquals(OlderVaultCopyStatus.Ready, review.files.single { it.name == redundant.name }.status)
        val results = confirm(review)
        assertEquals(OlderVaultCopyStatus.Kept, results[restored.name]?.status)
        assertContentEquals(edited, File(live.parentFile, restored.name).readBytes())
        assertFalse(redundant.exists())
    }

    @Test
    fun `a newer live twin cannot cover an edited password on the other row`() = runTest {
        val a = mail.copy(uuid = "", dateCreated = 2, createdAt = 1)
        val b = a.copy(id = "2", password = "second", dateCreated = 9)
        val edited = a.copy(password = "edited", dateCreated = 5)
        writeLive(b, a)
        val single = keep(edited)
        val reversed = review().files.single()
        assertEquals(1, reversed.extraEntryCount)
        assertEquals(OlderVaultCopyStatus.HasOwnEntries, reversed.status)
        writeLive(a, b)
        val both = keep(edited, b.copy(password = "older", dateCreated = 1))
        val matching = keep(b.copy(id = "7"), a.copy(id = "8"))
        val review = review()
        val files = review.files.associateBy { it.name }
        assertEquals(1, files[single.name]?.extraEntryCount)
        assertEquals(2, files[both.name]?.extraEntryCount)
        assertEquals(0, files[matching.name]?.extraEntryCount)
        confirm(review)
        assertTrue(single.exists() && both.exists())
        assertFalse(matching.exists())
    }

    @Test
    fun `a tied edit or additional history needs consent but a superseded single row does not`() = runTest {
        val current = mail.copy(dateCreated = 9, createdAt = 2)
        writeLive(current)
        val older = keep(current.copy(dateCreated = 5, password = "superseded"))
        val edited = keep(current.copy(notes = "different"))
        val createdEarlier = keep(current.copy(createdAt = 1))
        val history = keep(current.copy(activity = listOf(EntryActivity(5, EntryActivity.KIND_EDITED))))
        val files = review().files.associateBy { it.name }
        assertEquals(0, files[older.name]?.extraEntryCount)
        for (copy in listOf(edited, createdEarlier, history)) {
            assertEquals(1, files[copy.name]?.extraEntryCount)
        }
    }

    @Test
    fun `a different uncovered row with the same count needs new consent while a subset is safe`() = runTest {
        writeLive(mail)
        val changed = keep(mail, bank)
        val bytes = changed.readBytes()
        val subset = keep(bank, mail.copy(uuid = "third"))
        val review = review()
        assertEquals(1, review.files.single { it.name == changed.name }.extraEntryCount)
        assertEquals(2, review.files.single { it.name == subset.name }.extraEntryCount)
        writeLive(bank)
        val result = confirm(review, setOf(changed.name, subset.name))
        assertEquals(OlderVaultCopyStatus.Changed, result[changed.name]?.status)
        assertEquals(1, result[changed.name]?.extraEntryCount)
        assertContentEquals(bytes, changed.readBytes())
        assertEquals(OlderVaultCopyStatus.Removed, result[subset.name]?.status)
        assertFalse(subset.exists())
    }

    @Test
    fun `twins in a copy are compared separately and all live twins remain available`() = runTest {
        val first = mail.copy(uuid = "", createdAt = 1)
        val newer = first.copy(id = "2", password = "other-password", dateCreated = 3)
        writeLive(first)
        val file = keep(newer, first)
        val item = review().files.single()
        assertEquals(2, item.entryCount)
        assertEquals(1, item.extraEntryCount)
        assertEquals(OlderVaultCopyStatus.HasOwnEntries, item.status)
        writeLive(newer)
        assertEquals(1, review().files.single { it.name == file.name }.extraEntryCount)
        writeLive(newer, first)
        assertEquals(0, review().files.single { it.name == file.name }.extraEntryCount)
    }

    @Test
    fun `even explicit consent expires when another password in the copy would win a merge`() = runTest {
        val newer = mail.copy(password = "replacement", dateCreated = 3, createdAt = 1)
        writeLive(newer)
        val file = keep(newer, bank)
        val unchosen = keep(bank, newer)
        val review = review()
        assertTrue(review.files.all { it.extraEntryCount == 1 })
        writeLive(mail)
        val results = confirm(review, setOf(file.name))
        for (copy in listOf(file, unchosen)) {
            val result = results.getValue(copy.name)
            assertEquals(OlderVaultCopyStatus.Changed, result.status)
            assertEquals(2, result.extraEntryCount)
            assertTrue(copy.exists())
        }
    }

    @Test
    fun `a copy opening only with the previous password is reviewed and kept by default`() = runTest {
        val writer = LegacyVaultWriter(root, user)
        val password = writer.install(1, key)
        writeLive(mail)
        val old = format.seal(user, json(bank), key)
        val file = retain(old, VaultCopy.Unreadable)
        val upgrade = RecoveryUpgrade(recovery, format, storage)
        val proposal = upgrade.propose(user, key)
        upgrade.commit(user, key, proposal)
        assertEquals(CmsKekVaultCodec.Refused.KeyUnwrapFailed, CmsKekVaultCodec.open(old, listOf(proposal.phrase)))
        assertIs<CmsKekVaultCodec.Opened>(CmsKekVaultCodec.open(old, listOf(password))).plaintext.fill(0)
        val review = review()
        assertEquals(OlderVaultCopyStatus.HasOwnEntries, review.files.single().status)
        assertEquals(OlderVaultCopyStatus.Kept, confirm(review)[file.name]?.status)
        assertContentEquals(old, file.readBytes())
    }

    private suspend fun overwriteWith(row: PasswordEntry) {
        val tmp = File(root, "database/tmp").apply { mkdirs() }
        File(tmp, VaultStaging.INBOUND_VAULT).writeBytes(cipher.encryptVault(json(row), key))
        val reconciler = VaultReconciler(
            storage, preferences, cipher, identityForMerge, tmp.absolutePath,
            sessionKey = { key }, legacyKeyHandle = { { null } }, portableVaultFormat = format,
        )
        assertIs<Outcome.Success<Unit>>(reconciler.executeReconcileAction(ReconcileAction.Overwrite))
    }

    @Test
    fun `an RSA vault displaced by Overwrite survives a save and default removal`() = runTest {
        val writer = LegacyVaultWriter(root, user)
        writer.install(1, key)
        val rsa = writer.seal(json(mail))
        storage.create(user, rsa)
        overwriteWith(bank)
        writeLive(bank.copy(notes = "saved", dateCreated = 2, createdAt = 1))
        assertFalse(backup.readBytes().contentEquals(rsa))
        val redundant = keep(bank)
        val review = review()
        val displaced = review.files.single { it.format == OlderVaultFormat.PortableRsa }
        assertEquals(OlderVaultCopyStatus.HasOwnEntries, displaced.status)
        assertEquals(1, displaced.extraEntryCount)
        assertEquals(OlderVaultCopyStatus.Kept, confirm(review)[displaced.name]?.status)
        assertContentEquals(rsa, File(live.parentFile, displaced.name).readBytes())
        assertFalse(redundant.exists())
    }

    @Test
    fun `explicit choices cannot authorize hard links to the live file or backup`() = runTest {
        val current = createLive()
        val other = format.seal(user, json(bank), key)
        backup.writeBytes(other)
        val first = retain(current)
        val second = retain(other, VaultCopy.Unreadable)
        val before = review()
        assertEquals(OlderVaultCopyStatus.HasOwnEntries, before.files.single { it.name == second.name }.status)
        for ((file, target) in listOf(first to live, second to backup)) {
            assertTrue(file.delete())
            Files.createLink(file.toPath(), target.toPath())
        }
        val results = confirm(before, setOf(first.name, second.name))
        for (file in listOf(first, second)) {
            assertEquals(OlderVaultCopyStatus.Unsafe, results[file.name]?.status)
            assertTrue(file.exists())
        }
        val refreshed = review()
        assertEquals(2, refreshed.files.size)
        assertTrue(refreshed.files.all { it.status == OlderVaultCopyStatus.Unsafe })
        assertContentEquals(current, live.readBytes())
        assertContentEquals(other, backup.readBytes())
    }

    @Test
    fun `destroying the session after the first deletion stops removal and reports it`() = interruptedRemoval(true)

    @Test
    fun `cancelling the job after the first deletion stops removal and reports it`() = interruptedRemoval(false)

    private fun interruptedRemoval(destroySession: Boolean) = runTest {
        createLive()
        val files = listOf(keep(), retain(cipher.encryptVault(entries, key)))
            .sortedBy { it.name }
        val remaining = files.last().readBytes()
        var deletions = 0
        val job = launch {
            val removal = coroutineContext.job
            val repo = JvmOlderVaultCopiesRepository(
                preferences, recovery, storage, cipher, defaultContextFacade(), identityForMerge,
                afterDelete = {
                    deletions++
                    preferences.username = "other"
                    if (destroySession) session.destroy() else removal.cancel()
                },
            )
            val review = assertIs<Outcome.Success<OlderVaultCopies>>(repo.list()).value
            RemoveOlderVaultCopies(repo, vaultMessages)(review, emptySet())
        }
        job.join()
        assertTrue(job.isCancelled)
        assertEquals(1, deletions)
        assertFalse(files.first().exists())
        assertContentEquals(remaining, files.last().readBytes())
        assertEquals("Removing copies for $user was interrupted. Check the list again.", vaultMessages().first())
    }

    @Test
    fun `confirmation removes only the reviewed readable files and leaves the profile intact`() = runTest {
        val writer = LegacyVaultWriter(root, user)
        writer.install(1, key)
        val nonEmpty = """[{"id":"1","entryName":"mail","username":"a","password":"p","website":"","notes":"","dateCreated":1}]"""
        val current = format.seal(user, nonEmpty.encodeToByteArray(), key)
        storage.create(user, current)
        val record = writer.record.readBytes()
        val p12 = writer.p12.readBytes()
        val rsa = writer.seal(entries)
        backup.writeBytes(rsa)
        val first = retain(rsa, VaultCopy.LegacyRsa)
        val numbered = File(first.path + "-2").apply { writeBytes(rsa) }
        val imported = retain(cipher.encryptVault(entries, key))
        val portable = retain(format.seal(user, entries, key), VaultCopy.Unreadable)
        val review = review()
        assertEquals(
            mapOf(
                first.name to OlderVaultFormat.PortableRsa,
                numbered.name to OlderVaultFormat.PortableRsa,
                imported.name to OlderVaultFormat.SuiteFive,
                portable.name to OlderVaultFormat.Current,
            ),
            review.files.associate { it.name to it.format },
        )
        assertTrue(review.files.all { it.status == OlderVaultCopyStatus.Ready })
        assertContentEquals(rsa, first.readBytes())
        val late = retain(writer.seal(entries), VaultCopy.LegacyRsa)
        val results = confirm(review)
        assertEquals(review.files.map { it.name }.toSet(), results.keys)
        for (file in listOf(first, numbered, imported, portable)) {
            assertEquals(OlderVaultCopyStatus.Removed, results[file.name]?.status)
            assertFalse(file.exists())
        }
        assertTrue(late.exists())
        first.writeBytes(rsa)
        assertIs<Outcome.Error>(remove(review, emptySet()))
        assertContentEquals(rsa, first.readBytes())
        assertContentEquals(current, live.readBytes())
        assertContentEquals(rsa, backup.readBytes())
        assertContentEquals(record, writer.record.readBytes())
        assertContentEquals(p12, writer.p12.readBytes())
    }

    @Test
    fun `a colliding account cannot lose its copy while a readable RSA import is removed`() = runTest {
        val other = "BB1"
        assertEquals(user.hashCode(), other.hashCode())
        createLive()
        val foreign = cipher.createSession("other").sessionKey
        val bytes = try {
            cipher.encryptVault(entries, foreign)
        } finally {
            foreign.destroy()
        }
        val name = assertNotNull(storage.retainPreMigration(other, bytes))
        val file = File(live.parentFile, name)
        val rsa = retain(JvmCryptoService().encryptBytes(entries, CryptoKey(identity.public)), VaultCopy.Unreadable)
        val review = review()
        val item = review.files.single { it.name == name }
        assertEquals(OlderVaultFormat.SuiteFive, item.format)
        assertEquals(OlderVaultCopyStatus.Unreadable, item.status)
        assertEquals(OlderVaultFormat.Rsa, review.files.single { it.name == rsa.name }.format)
        val result = confirm(review)
        assertEquals(item, result[name])
        assertContentEquals(bytes, file.readBytes())
        assertEquals(OlderVaultCopyStatus.Removed, result[rsa.name]?.status)
        assertFalse(rsa.exists())
    }

    @Test
    fun `a readable replacement of the same length is kept and the result names it`() = runTest {
        createLive()
        val original = cipher.encryptVault(entries, key)
        val file = retain(original)
        val review = review()
        val replacement = cipher.encryptVault(entries, key)
        assertEquals(original.size, replacement.size)
        assertFalse(original.contentEquals(replacement))
        file.writeBytes(replacement)
        assertEquals(OlderVaultCopyStatus.Changed, confirm(review)[file.name]?.status)
        assertContentEquals(replacement, file.readBytes())
    }

    @Test
    fun `a change during decryption to the copy live vault or record stops deletion`() = runTest {
        val current = createLive()
        val record = File(root, "keystore/$user/portable-recovery.pmk")
        val bytes = cipher.encryptVault(entries, key)
        val file = retain(bytes)
        var change: () -> Unit = {}
        val racing = object : VaultCipher by cipher {
            override fun decryptVault(
                ciphertext: ByteArray,
                sessionKey: VaultSessionKey,
                legacyPrivateKey: () -> CryptoKey?,
            ) = cipher.decryptVault(ciphertext, sessionKey, legacyPrivateKey).also { change() }
        }
        val repo = JvmOlderVaultCopiesRepository(
            preferences, recovery, storage, racing, defaultContextFacade(), identityForMerge,
        )
        suspend fun race(action: () -> Unit) {
            change = {}
            val review = assertIs<Outcome.Success<OlderVaultCopies>>(repo.list()).value
            assertEquals(OlderVaultCopyStatus.Ready, review.files.single().status)
            change = action
            val result = assertIs<Outcome.Success<List<OlderVaultCopy>>>(repo.remove(review, emptySet())).value.single()
            assertTrue(result.status != OlderVaultCopyStatus.Removed)
            assertTrue(file.isFile)
        }
        val replacement = cipher.encryptVault(entries, key)
        race { file.writeBytes(replacement) }
        assertContentEquals(replacement, file.readBytes())
        race { live.writeBytes(byteArrayOf(1)) }
        live.writeBytes(current)
        race { assertTrue(record.delete()) }
        assertFalse(record.exists())
        assertContentEquals(replacement, file.readBytes())
    }

    @Test
    fun `an incomplete list or trailing data in an RSA copy is never marked for removal`() = runTest {
        val writer = LegacyVaultWriter(root, user)
        writer.install(1, key)
        createLive()
        val malformed = retain(cipher.encryptVault("[{}]".encodeToByteArray(), key))
        val trailing = retain(writer.seal(entries) + byteArrayOf(1), VaultCopy.LegacyRsa)
        val review = review()
        assertEquals(OlderVaultCopyStatus.InvalidContents, review.files.single { it.name == malformed.name }.status)
        assertEquals(OlderVaultCopyStatus.Unreadable, review.files.single { it.name == trailing.name }.status)
        assertTrue(confirm(review).values.none { it.status == OlderVaultCopyStatus.Removed })
        assertTrue(malformed.isFile && trailing.isFile)
    }

    @Test
    fun `a missing damaged or invalid live list blocks both review and confirmation`() = runTest {
        val current = createLive()
        val bytes = cipher.encryptVault(entries, key)
        val file = retain(bytes)
        val badJson = format.seal(user, "[{}]".encodeToByteArray(), key)
        val empty = format.seal(user, ByteArray(0), key)
        val damaged = current.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        val truncated = current.copyOf(current.size / 2)
        val zero = ByteArray(0)
        val garbage = byteArrayOf(1, 2, 3)
        val rsaImport = JvmCryptoService().encryptBytes(entries, CryptoKey(identity.public))
        for (bad in listOf(null, damaged, truncated, garbage, badJson, empty, zero, bytes, rsaImport)) {
            live.writeBytes(current)
            val review = review()
            if (bad == null) assertTrue(live.delete()) else live.writeBytes(bad)
            val refusal = assertIs<Outcome.Error>(list())
            val confirmation = assertIs<Outcome.Error>(remove(review, emptySet()))
            assertEquals(refusal.message, confirmation.message)
            when (bad) {
                null -> assertTrue("read the current vault" in refusal.message)
                bytes, rsaImport -> assertEquals("Open your password list first.", refusal.message)
                badJson -> assertTrue("valid password list" in refusal.message)
                zero -> assertEquals("The current vault file is empty. All copies were kept.", refusal.message)
                empty -> assertEquals("Your password list is empty. All copies were kept.", refusal.message)
                else -> assertEquals("The current vault cannot be opened. All copies were kept.", refusal.message)
            }
            assertContentEquals(bytes, file.readBytes())
        }
    }

    @Test
    fun `a failed reseal directs the user to finish the upgrade and keeps every copy`() = runTest {
        val writer = LegacyVaultWriter(root, user)
        writer.install(1, key)
        val current = createLive()
        val copy = retain(writer.seal(entries), VaultCopy.LegacyRsa)
        val review = review()
        val blocked = object : PasswordDatabaseStorage by storage {
            override fun replaceIfUnchanged(
                username: String, expected: ByteArray, replacement: ByteArray, rotateBackup: Boolean,
            ): Boolean = false
        }
        val upgrade = RecoveryUpgrade(recovery, format, blocked)
        val proposal = upgrade.propose(user, key)
        assertFailsWith<IllegalStateException> { upgrade.commit(user, key, proposal) }
        assertContentEquals(current, live.readBytes())
        format.open(user, current, key).fill(0)
        val message = "Finish the recovery phrase upgrade first. All copies were kept."
        assertEquals(message, assertIs<Outcome.Error>(list()).message)
        assertEquals(message, assertIs<Outcome.Error>(remove(review, emptySet())).message)
        assertTrue(copy.exists())

        live.writeBytes(current.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() })
        assertEquals("The current vault cannot be opened. All copies were kept.", assertIs<Outcome.Error>(list()).message)
    }

    @Test
    fun `a missing P12 with a backup directs the user to the list without restoring it`() = missingP12(true)

    @Test
    fun `a missing P12 without a backup offers a retry without promising a repair`() = missingP12(false)

    private fun missingP12(withBackup: Boolean) = runTest {
        val writer = LegacyVaultWriter(root, user)
        writer.install(1, key)
        createLive()
        val file = keep()
        val review = review()
        val rsa = writer.seal(entries)
        storage.write(user, rsa)
        val previous = File(writer.p12.parentFile, "portable-recovery.previous")
        val p12 = writer.p12.readBytes()
        if (withBackup) assertTrue(writer.p12.renameTo(previous)) else assertTrue(writer.p12.delete())

        assertEquals(EXPECTED_RSA_OPEN_FAILURE, assertIs<Outcome.Error>(list()).message)
        assertFalse(writer.p12.exists())
        assertEquals(EXPECTED_RSA_OPEN_FAILURE, assertIs<Outcome.Error>(remove(review, emptySet())).message)
        assertFalse(writer.p12.exists())
        if (withBackup) assertContentEquals(p12, previous.readBytes()) else assertFalse(previous.exists())
        assertTrue(file.exists())
        assertContentEquals(rsa, live.readBytes())
    }

    @Test
    fun `without a file lock neither review nor confirmation proceeds`() = runTest {
        createLive()
        val bytes = cipher.encryptVault(entries, key)
        val file = retain(bytes)
        val review = review()
        val lock = File(root, "database/vault.lock")
        FileChannel.open(lock.toPath(), StandardOpenOption.WRITE).use { channel ->
            val held = channel.lock()
            try {
                assertTrue("Try again" in assertIs<Outcome.Error>(list()).message)
            } finally {
                held.release()
            }
        }
        assertTrue(lock.delete() && lock.mkdir())
        val message = "This storage does not allow safe removal. All copies were kept."
        assertEquals(message, assertIs<Outcome.Error>(list()).message)
        assertEquals(message, assertIs<Outcome.Error>(remove(review, emptySet())).message)
        assertContentEquals(bytes, file.readBytes())
    }

    @Test
    fun `a different session or an invented review cannot authorize deletion`() = runTest {
        createLive()
        val file = retain(cipher.encryptVault(entries, key))
        val review = review()
        assertIs<Outcome.Error>(remove(object : OlderVaultCopies(user, review.files) {}, emptySet()))
        preferences.session = "another session"
        assertIs<Outcome.Error>(remove(review, emptySet()))
        assertTrue(file.exists())
    }

    @Test
    fun `links unknown names and mismatched hashes cannot authorize deletion`() = runTest {
        val current = createLive()
        val bytes = cipher.encryptVault(entries, key)
        val file = retain(bytes)
        val unknown = File(live.path + ".premigration.notes").apply { writeBytes(bytes) }
        val mismatch = File(live.path + ".unreadable." + "0".repeat(64)).apply { writeBytes(bytes) }
        val link = File(live.path + ".premigration.cms-rsa." + "1".repeat(64))
        Files.createSymbolicLink(link.toPath(), live.toPath())
        val review = review()
        val kept = review.files.filter { it.status != OlderVaultCopyStatus.Ready }
        assertEquals(setOf(unknown.name, mismatch.name, link.name), kept.map { it.name }.toSet())
        assertTrue(file.delete())
        backup.writeBytes(bytes)
        Files.createSymbolicLink(file.toPath(), backup.toPath())
        val result = confirm(review)
        assertTrue(result.values.none { it.status == OlderVaultCopyStatus.Removed })
        assertTrue(Files.isSymbolicLink(file.toPath()) && Files.isSymbolicLink(link.toPath()))
        assertContentEquals(current, live.readBytes())
        assertContentEquals(bytes, backup.readBytes())
        assertContentEquals(bytes, unknown.readBytes())
        assertContentEquals(bytes, mismatch.readBytes())
    }

    @Test
    fun `checking RSA copies never repairs a missing P12 from its previous file`() = runTest {
        val writer = LegacyVaultWriter(root, user)
        writer.install(1, key)
        createLive()
        val file = retain(writer.seal(entries), VaultCopy.LegacyRsa)
        val previous = File(writer.p12.parentFile, "portable-recovery.previous")
        val p12 = writer.p12.readBytes()
        val before = review()
        assertEquals(OlderVaultCopyStatus.Ready, before.files.single().status)
        assertTrue(writer.p12.renameTo(previous))
        assertEquals(OlderVaultCopyStatus.Unreadable, confirm(before)[file.name]?.status)
        val review = review()
        assertEquals(OlderVaultCopyStatus.Unreadable, review.files.single().status)
        assertEquals(OlderVaultCopyStatus.Unreadable, confirm(review)[file.name]?.status)
        assertTrue(file.exists())
        assertFalse(writer.p12.exists())
        assertContentEquals(p12, previous.readBytes())
    }

    private class Preferences(var username: String) : UserPreferences {
        var session = "vault-copy-test"
        override suspend fun getUser() = AppUser.LoggedIn(username, Password("h", "s"))
        override suspend fun getSessionId() = session
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun clear() = Unit
    }
}
