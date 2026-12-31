package ai.passman.platform.recovery

import ai.passman.cache.di.passmanSessionScope
import ai.passman.crypto.CryptoKey
import ai.passman.crypto.vault.VaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.settings.exception.PortableVaultFailure
import ai.passman.domain.settings.model.OlderVaultCopies
import ai.passman.domain.settings.model.OlderVaultCopy
import ai.passman.domain.settings.model.OlderVaultCopyStatus
import ai.passman.domain.settings.model.OlderVaultFormat
import ai.passman.domain.settings.repository.OlderVaultCopiesRepository
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.repository.LiveVaultEntries
import ai.passman.platform.repository.PasswordEntryIdentity
import ai.passman.platform.repository.VaultJson
import ai.passman.platform.repository.live
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.storage.OlderVaultFiles
import ai.passman.platform.vault.CmsKekVaultCodec
import ai.passman.platform.vault.VaultKind
import ai.passman.platform.vault.openLegacyVault
import ai.passman.platform.vault.vaultKind
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY_HANDLE
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.koin.core.qualifier.named
import org.koin.core.scope.Scope

private const val NOT_CONVERTED = "Open your password list first."
private const val UNREADABLE_VAULT = "The current vault cannot be opened. All copies were kept."
private const val RSA_OPEN_FAILURE =
    "The current vault could not be opened. Open your password list to try again. All copies were kept."
private const val UPGRADE_PENDING = "Finish the recovery phrase upgrade first. All copies were kept."
private const val EMPTY_PASSWORD_LIST = "Your password list is empty. All copies were kept."

internal class JvmOlderVaultCopiesRepository(
    private val userPreferences: UserPreferences,
    private val recovery: JvmPortableVaultRecovery,
    private val storage: JvmPasswordDatabaseStorage,
    private val vaultCipher: VaultCipher,
    private val coroutinesContextFacade: CoroutinesContextFacade,
    private val entryIdentity: PasswordEntryIdentity,
    private val afterDelete: () -> Unit = {},
) : OlderVaultCopiesRepository {
    private class Candidate(
        val item: OlderVaultCopy,
        val ciphertext: ByteArray? = null,
        // The copy must be byte-identical at confirmation, so positions identify even twin rows.
        val uncovered: Set<Int> = emptySet(),
    )

    private class Review(
        username: String,
        val sessionId: String,
        val candidates: List<Candidate>,
    ) : OlderVaultCopies(username, candidates.map { it.item }) {
        var used = false
    }

    override suspend fun list(): Outcome<OlderVaultCopies> =
        withVault<OlderVaultCopies>(ifEmpty = { username -> object : OlderVaultCopies(username, emptyList()) {} }) { vault ->
            val candidates = vault.files.names().map { vault.inspect(it) }
            Outcome.Success(Review(vault.username, vault.sessionId, candidates))
        }

    override suspend fun remove(review: OlderVaultCopies, chosen: Set<String>): Outcome<List<OlderVaultCopy>> {
        val selected = chosen.toSet()
        return withVault { vault ->
            if (review !is Review || review.used || review.username != vault.username || review.sessionId != vault.sessionId) {
                return@withVault failure("This review is no longer valid. Check the copies again.")
            }
            review.used = true
            Outcome.Success(review.candidates.map { vault.remove(it, selected) })
        }
    }

    private suspend fun <T : Any> withVault(
        ifEmpty: ((String) -> T)? = null,
        action: (Vault) -> Outcome<T>,
    ): Outcome<T> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                val user = userPreferences.getUser() as? AppUser.LoggedIn
                    ?: return@catchingCancellable failure("Sign in first.")
                if (ifEmpty != null && storage.noOlderVaultCopies(user.userName)) {
                    return@catchingCancellable Outcome.Success(ifEmpty(user.userName))
                }
                val sessionId = userPreferences.getSessionId()
                passmanSessionScope(sessionId) { scope ->
                    val session = scope.get<VaultSession>(named(VAULT_SESSION_HANDLE))
                    val key = session.require()
                    val context = currentCoroutineContext()
                    storage.withOlderVaultFiles(user.userName, lockFailure = { contended ->
                        if (contended) failure("Could not lock the vault. All copies were kept. Try again.")
                        else failure("This storage does not allow safe removal. All copies were kept.")
                    }) { files ->
                        context.ensureActive()
                        val live = catchingCancellable { files.readLive() }.getOrNull()
                            ?: return@withOlderVaultFiles failure("Could not read the current vault. All copies were kept.")
                        if (live.isEmpty()) {
                            return@withOlderVaultFiles failure("The current vault file is empty. All copies were kept.")
                        }
                        val kind = vaultKind(live)
                        if (kind == VaultKind.NotPortable) {
                            if (live[0] == 0x30.toByte()) return@withOlderVaultFiles failure(UNREADABLE_VAULT)
                            val readable = catchingCancellable { openImport(live, key, scope).plaintext.fill(0) }.isSuccess
                            return@withOlderVaultFiles failure(if (readable) NOT_CONVERTED else UNREADABLE_VAULT)
                        }
                        val snapshot = catchingCancellable { recovery.snapshot(user.userName, key) }.getOrNull()
                            ?: return@withOlderVaultFiles failure("Could not read the recovery record. All copies were kept.")
                        if (kind == VaultKind.LegacyRsa) {
                            val readable = catchingCancellable {
                                openRsaVault(live, user.userName, snapshot.record).fill(0)
                            }.isSuccess
                            return@withOlderVaultFiles failure(if (readable) NOT_CONVERTED else RSA_OPEN_FAILURE)
                        }
                        val opened = CmsKekVaultCodec.open(live, listOf(snapshot.record.secret))
                        if (opened !is CmsKekVaultCodec.Opened) {
                            val previous = snapshot.record.legacySecret
                            val pending = previous != null && recovery.opensWith(live, previous)
                            return@withOlderVaultFiles failure(if (pending) UPGRADE_PENDING else UNREADABLE_VAULT)
                        }
                        if (opened.plaintext.isEmpty()) return@withOlderVaultFiles failure(EMPTY_PASSWORD_LIST)
                        val rows = entries(opened.plaintext)
                        if (rows == null) {
                            return@withOlderVaultFiles failure(
                                "The current vault does not contain a valid password list. All copies were kept.",
                            )
                        }
                        action(Vault(user.userName, sessionId, files, live, LiveVaultEntries(rows), snapshot, key, scope) {
                            context.ensureActive()
                            if (session.current !== key) throw CancellationException("Vault session ended")
                        })
                    }
                }
            }.getOrElse { failure("Could not check the vault files. Open Settings and try again.") }
        }

    private inner class Vault(
        val username: String,
        val sessionId: String,
        val files: OlderVaultFiles,
        private val live: ByteArray,
        private val current: LiveVaultEntries,
        private val snapshot: JvmPortableVaultRecovery.Snapshot,
        private val key: VaultSessionKey,
        private val scope: Scope,
        private val checkSession: () -> Unit,
    ) {
        private val record get() = snapshot.record

        fun inspect(name: String): Candidate {
            checkSession()
            val bytes = catchingCancellable { files.readCopy(name) }.getOrNull()
                ?: return Candidate(OlderVaultCopy(name, OlderVaultFormat.Unknown, OlderVaultCopyStatus.Unsafe))
            return describe(name, bytes)
        }

        fun remove(candidate: Candidate, chosen: Set<String>): OlderVaultCopy {
            checkSession()
            val item = candidate.item
            val expected = candidate.ciphertext ?: return item
            return catchingCancellable {
                val bytes = catchingCancellable { files.readCopy(item.name) }.getOrNull()
                    ?: return@catchingCancellable item.copy(status = OlderVaultCopyStatus.Unsafe)
                if (!bytes.contentEquals(expected)) {
                    return@catchingCancellable item.copy(status = OlderVaultCopyStatus.Changed)
                }
                val currentCopy = describe(item.name, bytes)
                checkSession()
                val checked = currentCopy.item
                if (currentCopy.ciphertext == null) return@catchingCancellable checked
                if (!candidate.uncovered.containsAll(currentCopy.uncovered)) {
                    return@catchingCancellable checked.copy(status = OlderVaultCopyStatus.Changed)
                }
                if (!item.isMarkedForRemoval(chosen) || !checked.isMarkedForRemoval(chosen)) {
                    return@catchingCancellable checked.copy(status = OlderVaultCopyStatus.Kept)
                }
                // Recovery records have a different lock and can change while a copy is opening.
                val unchanged = catchingCancellable {
                    files.readLive().contentEquals(live) &&
                        recovery.snapshot(username, key).bytes.contentEquals(snapshot.bytes)
                }.getOrDefault(false)
                if (!unchanged) {
                    return@catchingCancellable item.copy(status = OlderVaultCopyStatus.VaultChanged)
                }
                val removed = files.deleteIfUnchanged(item.name, expected, checkSession)
                if (removed) afterDelete()
                checked.copy(status = if (removed) OlderVaultCopyStatus.Removed else OlderVaultCopyStatus.Changed)
            }.getOrElse { item.copy(status = OlderVaultCopyStatus.Failed) }.also { checkSession() }
        }

        private fun describe(name: String, bytes: ByteArray): Candidate {
            val kind = vaultKind(bytes)
            var format = when (kind) {
                VaultKind.Current -> OlderVaultFormat.Current
                VaultKind.LegacyRsa -> OlderVaultFormat.PortableRsa
                VaultKind.NotPortable -> importFormat(bytes)
            }
            val modifiedAt = catchingCancellable { files.modifiedAtMs(name) }.getOrNull()
                ?: return Candidate(OlderVaultCopy(name, format, OlderVaultCopyStatus.Unsafe))
            if (!files.matchesName(name, bytes)) {
                return Candidate(OlderVaultCopy(name, format, OlderVaultCopyStatus.UnrecognizedName, modifiedAt))
            }
            val plaintext = catchingCancellable {
                when (kind) {
                    VaultKind.Current -> {
                        val result = CmsKekVaultCodec.open(bytes, listOfNotNull(record.secret, record.legacySecret))
                        (result as? CmsKekVaultCodec.Opened)?.plaintext
                    }
                    VaultKind.LegacyRsa -> openRsaVault(bytes, username, record)
                    VaultKind.NotPortable -> {
                        val opened = openImport(bytes, key, scope)
                        format = if (opened.needsMigration) OlderVaultFormat.Rsa else OlderVaultFormat.SuiteFive
                        opened.plaintext
                    }
                }
            }.getOrNull()
            if (plaintext == null) return Candidate(OlderVaultCopy(name, format, OlderVaultCopyStatus.Unreadable, modifiedAt))
            val rows = if (plaintext.isEmpty()) emptyList() else entries(plaintext)?.live()
            if (rows == null) return Candidate(OlderVaultCopy(name, format, OlderVaultCopyStatus.InvalidContents, modifiedAt))
            val uncovered = current.uncoveredRows(rows)
            val status = if (uncovered.isEmpty()) OlderVaultCopyStatus.Ready else OlderVaultCopyStatus.HasOwnEntries
            val item = OlderVaultCopy(name, format, status, modifiedAt, entryCount = rows.size, extraEntryCount = uncovered.size)
            return Candidate(item, bytes, uncovered)
        }
    }

    private fun openRsaVault(bytes: ByteArray, username: String, record: RecoveryRecord): ByteArray =
        openLegacyVault(bytes, recovery.readPinnedMaterial(username, record))

    private fun openImport(bytes: ByteArray, key: VaultSessionKey, scope: Scope) =
        vaultCipher.decryptVault(bytes, key) { scope.get<CryptoKey>(named(PRIVATE_DECRYPTION_KEY_HANDLE)) }

    private fun importFormat(bytes: ByteArray): OlderVaultFormat {
        if (bytes.size < 6 || bytes.decodeToString(0, 4) != "PMNV" || bytes[4] != 1.toByte()) {
            return OlderVaultFormat.Unknown
        }
        return when (bytes[5].toInt()) {
            2 -> OlderVaultFormat.Rsa
            5 -> OlderVaultFormat.SuiteFive
            else -> OlderVaultFormat.Unknown
        }
    }

    private fun entries(plaintext: ByteArray): List<PasswordEntry>? = try {
        catchingCancellable {
            val rows = VaultJson.decodeFromString<List<PasswordEntry>>(plaintext.decodeToString(throwOnInvalidSequence = true))
            entryIdentity.stabilize(rows)
        }.getOrNull()
    } finally {
        plaintext.fill(0)
    }

    private fun failure(message: String) = Outcome.Error(message, PortableVaultFailure())
}
