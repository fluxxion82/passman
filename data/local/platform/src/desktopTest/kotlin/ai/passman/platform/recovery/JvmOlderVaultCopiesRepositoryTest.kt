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
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.settings.ListOlderVaultCopies
import ai.passman.domain.settings.RemoveOlderVaultCopies
import ai.passman.domain.settings.model.OlderVaultCopies
import ai.passman.domain.settings.model.OlderVaultCopy
import ai.passman.domain.settings.model.OlderVaultCopyStatus
import ai.passman.domain.settings.model.OlderVaultFormat
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.platform.crypto.JvmSha256Service
import ai.passman.platform.repository.PasswordEntryIdentity
import ai.passman.platform.repository.tombstoned
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.storage.VaultCopy
import ai.passman.platform.vault.JvmPortableCmsVaultFormat
import ai.passman.platform.vault.LegacyVaultWriter
import ai.passman.repo.Platform
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY_HANDLE
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import java.io.File
import java.nio.file.Files
import java.security.KeyPairGenerator
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.dsl.module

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
    private val remove = RemoveOlderVaultCopies(repository)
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

    private suspend fun confirm(review: OlderVaultCopies) =
        assertIs<Outcome.Success<List<OlderVaultCopy>>>(remove(review)).value.associateBy { it.name }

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
        assertEquals(OlderVaultCopyStatus.Removed, confirm(review)[extra.name]?.status)
    }

    @Test
    fun `an entry deleted later is extra and a deletion marker in a copy is not an entry`() = runTest {
        writeLive(mail, bank.tombstoned(5))
        keep(mail.tombstoned(4), bank)
        val item = review().files.single()
        assertEquals(1, item.entryCount)
        assertEquals(1, item.extraEntryCount)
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
        assertIs<Outcome.Error>(remove(review))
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
            val result = assertIs<Outcome.Success<List<OlderVaultCopy>>>(repo.remove(review)).value.single()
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
        for (bad in listOf(null, damaged, badJson, empty, bytes)) {
            live.writeBytes(current)
            val review = review()
            if (bad == null) assertTrue(live.delete()) else live.writeBytes(bad)
            val refusal = assertIs<Outcome.Error>(list())
            val confirmation = assertIs<Outcome.Error>(remove(review))
            assertEquals(refusal.message, confirmation.message)
            when (bad) {
                null -> assertTrue("read the current vault" in refusal.message)
                badJson, empty -> assertTrue("valid password list" in refusal.message)
                else -> assertTrue("open the current vault" in refusal.message)
            }
            assertContentEquals(bytes, file.readBytes())
        }
    }

    @Test
    fun `the previous password opening the live vault does not authorize removal`() = runTest {
        val writer = LegacyVaultWriter(root, user)
        writer.install(1, key)
        val current = createLive()
        val copy = retain(writer.seal(entries), VaultCopy.LegacyRsa)
        val review = review()
        val proposal = RecoveryUpgrade(recovery, format, storage).propose(user, key)
        recovery.commitPhrase(user, key, proposal.before, proposal.phrase)
        format.open(user, current, key).fill(0)
        assertIs<Outcome.Error>(list())
        assertIs<Outcome.Error>(remove(review))
        assertTrue(copy.exists())
    }

    @Test
    fun `without a file lock neither review nor confirmation proceeds`() = runTest {
        createLive()
        val bytes = cipher.encryptVault(entries, key)
        val file = retain(bytes)
        val review = review()
        val lock = File(root, "database/vault.lock")
        assertTrue(lock.delete() && lock.mkdir())
        assertIs<Outcome.Error>(list())
        assertIs<Outcome.Error>(remove(review))
        assertContentEquals(bytes, file.readBytes())
    }

    @Test
    fun `a different session or an invented review cannot authorize deletion`() = runTest {
        createLive()
        val file = retain(cipher.encryptVault(entries, key))
        val review = review()
        assertIs<Outcome.Error>(remove(object : OlderVaultCopies(review.files) {}))
        preferences.session = "another session"
        assertIs<Outcome.Error>(remove(review))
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

    private class Preferences(private val username: String) : UserPreferences {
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
