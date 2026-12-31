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
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.bouncycastle.asn1.ASN1Primitive
import org.koin.core.qualifier.named
import org.koin.core.scope.Scope

internal class JvmOlderVaultCopiesRepository(
    private val userPreferences: UserPreferences,
    private val recovery: JvmPortableVaultRecovery,
    private val storage: JvmPasswordDatabaseStorage,
    private val vaultCipher: VaultCipher,
    private val coroutinesContextFacade: CoroutinesContextFacade,
    private val entryIdentity: PasswordEntryIdentity,
) : OlderVaultCopiesRepository {
    private class Candidate(val item: OlderVaultCopy, val ciphertext: ByteArray? = null)

    private class Review(
        val username: String,
        val sessionId: String,
        val candidates: List<Candidate>,
    ) : OlderVaultCopies(candidates.map { it.item }) {
        var used = false
    }

    override suspend fun list(): Outcome<OlderVaultCopies> = withVault { vault ->
        val candidates = vault.files.names().map { vault.inspect(it) }
        Outcome.Success(Review(vault.username, vault.sessionId, candidates))
    }

    override suspend fun remove(review: OlderVaultCopies): Outcome<List<OlderVaultCopy>> = withVault { vault ->
        if (review !is Review || review.used || review.username != vault.username || review.sessionId != vault.sessionId) {
            return@withVault failure("This review is no longer valid. Check the copies again.")
        }
        review.used = true
        Outcome.Success(review.candidates.map { vault.remove(it) })
    }

    private suspend fun <T : Any> withVault(action: (Vault) -> Outcome<T>): Outcome<T> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                val user = userPreferences.getUser() as? AppUser.LoggedIn
                    ?: return@catchingCancellable failure("Sign in first.")
                val sessionId = userPreferences.getSessionId()
                passmanSessionScope(sessionId) { scope ->
                    val session = scope.get<VaultSession>(named(VAULT_SESSION_HANDLE))
                    val key = session.require()
                    val context = currentCoroutineContext()
                    storage.withOlderVaultFiles(user.userName) { files ->
                        context.ensureActive()
                        val snapshot = catchingCancellable { recovery.snapshot(user.userName, key) }.getOrNull()
                            ?: return@withOlderVaultFiles failure("Could not read the recovery record. All copies were kept.")
                        val live = catchingCancellable { files.readLive() }.getOrNull()
                            ?: return@withOlderVaultFiles failure("Could not read the current vault. All copies were kept.")
                        val opened = CmsKekVaultCodec.open(live, listOf(snapshot.record.secret))
                        if (opened !is CmsKekVaultCodec.Opened) {
                            return@withOlderVaultFiles failure(
                                "Could not open the current vault with your recovery details. All copies were kept.",
                            )
                        }
                        val currentIds = entryIds(opened.plaintext)?.toSet()
                        if (currentIds == null) {
                            return@withOlderVaultFiles failure(
                                "The current vault does not contain a valid password list. All copies were kept.",
                            )
                        }
                        action(Vault(user.userName, sessionId, files, live, currentIds, snapshot, key, scope) {
                            context.ensureActive()
                            check(session.current === key)
                        })
                    } ?: failure("Could not lock the vault. All copies were kept. Try again.")
                }
            }.getOrElse { failure("Could not check the vault files. Open Settings and try again.") }
        }

    private inner class Vault(
        val username: String,
        val sessionId: String,
        val files: OlderVaultFiles,
        private val live: ByteArray,
        private val currentIds: Set<String>,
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
            val item = describe(name, bytes)
            return Candidate(item, bytes.takeIf { item.status == OlderVaultCopyStatus.Ready })
        }

        fun remove(candidate: Candidate): OlderVaultCopy {
            val item = candidate.item
            val expected = candidate.ciphertext ?: return item
            return catchingCancellable {
                val bytes = catchingCancellable { files.readCopy(item.name) }.getOrNull()
                    ?: return@catchingCancellable item.copy(status = OlderVaultCopyStatus.Unsafe)
                if (!bytes.contentEquals(expected)) {
                    return@catchingCancellable item.copy(status = OlderVaultCopyStatus.Changed)
                }
                val checked = describe(item.name, bytes)
                if (checked.status != OlderVaultCopyStatus.Ready) return@catchingCancellable checked
                if (checkNotNull(checked.extraEntryCount) > checkNotNull(item.extraEntryCount)) {
                    return@catchingCancellable checked.copy(status = OlderVaultCopyStatus.Changed)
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
                checked.copy(status = if (removed) OlderVaultCopyStatus.Removed else OlderVaultCopyStatus.Changed)
            }.getOrElse { item.copy(status = OlderVaultCopyStatus.Failed) }
        }

        private fun describe(name: String, bytes: ByteArray): OlderVaultCopy {
            val kind = vaultKind(bytes)
            var format = when (kind) {
                VaultKind.Current -> OlderVaultFormat.Current
                VaultKind.LegacyRsa -> OlderVaultFormat.PortableRsa
                VaultKind.NotPortable -> importFormat(bytes)
            }
            val modifiedAt = catchingCancellable { files.modifiedAtMs(name) }.getOrNull()
                ?: return OlderVaultCopy(name, format, OlderVaultCopyStatus.Unsafe)
            if (!files.matchesName(name, bytes)) {
                return OlderVaultCopy(name, format, OlderVaultCopyStatus.UnrecognizedName, modifiedAt)
            }
            val plaintext = catchingCancellable {
                when (kind) {
                    VaultKind.Current -> {
                        val result = CmsKekVaultCodec.open(bytes, listOfNotNull(record.secret, record.legacySecret))
                        (result as? CmsKekVaultCodec.Opened)?.plaintext
                    }
                    VaultKind.LegacyRsa -> {
                        // The legacy reader can open the first envelope and ignore trailing bytes.
                        ASN1Primitive.fromByteArray(bytes)
                        openLegacyVault(bytes, recovery.readPinnedMaterial(username, record))
                    }
                    VaultKind.NotPortable -> {
                        val opened = vaultCipher.decryptVault(bytes, key) {
                            scope.get<CryptoKey>(named(PRIVATE_DECRYPTION_KEY_HANDLE))
                        }
                        format = if (opened.needsMigration) OlderVaultFormat.Rsa else OlderVaultFormat.SuiteFive
                        opened.plaintext
                    }
                }
            }.getOrNull()
            if (plaintext == null) return OlderVaultCopy(name, format, OlderVaultCopyStatus.Unreadable, modifiedAt)
            val ids = if (plaintext.isEmpty()) emptyList() else entryIds(plaintext)
            if (ids == null) return OlderVaultCopy(name, format, OlderVaultCopyStatus.InvalidContents, modifiedAt)
            return OlderVaultCopy(
                name, format, OlderVaultCopyStatus.Ready, modifiedAt,
                entryCount = ids.size,
                extraEntryCount = ids.count { it !in currentIds },
            )
        }
    }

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

    private fun entryIds(plaintext: ByteArray): List<String>? = try {
        catchingCancellable {
            val rows = VaultJson.decodeFromString<List<PasswordEntry>>(plaintext.decodeToString(throwOnInvalidSequence = true))
            entryIdentity.stabilize(rows.live()).map { it.uuid }
        }.getOrNull()
    } finally {
        plaintext.fill(0)
    }

    private fun failure(message: String) = Outcome.Error(message, PortableVaultFailure())
}
