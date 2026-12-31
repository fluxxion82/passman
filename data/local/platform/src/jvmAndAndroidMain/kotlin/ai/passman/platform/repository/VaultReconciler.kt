package ai.passman.platform.repository

import ai.passman.crypto.CryptoKey
import ai.passman.crypto.vault.VaultCipher
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.storage.VaultCopy
import ai.passman.platform.vault.PortableVaultFormat
import ai.passman.platform.vault.VaultKind
import ai.passman.platform.vault.sealAndVerify
import ai.passman.logging.KLogger
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.settings.exception.TransferFailure
import ai.passman.domain.settings.model.ReconcileAction
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.repository.UserPreferences
import kotlin.time.Clock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import java.io.File
import java.nio.file.NoSuchFileException

/**
 * The vault half of the receive side: opening a vault-shaped blob of any generation, and reconciling
 * a staged inbound copy against the live vault.
 *
 * Split out of [FileTransferRepository], which keeps the server lifecycle and the handler wiring and
 * calls [openVault] on this object from its upload and sync-pull handlers.
 *
 * @property sessionKey the session's device master key, resolved by the repository.
 * @property legacyKeyHandle resolves the session scope (suspending) and hands back the *lazy*
 *   legacy-key lookup [VaultCipher.decryptVault] consults only for pre-suite-5 bytes. Two stages
 *   because that provider is not a suspending function: resolving the key eagerly here would open
 *   the PKCS#12 identity store on every vault read, which is exactly what its laziness prevents.
 */
internal class VaultReconciler(
    private val passwordDatabaseStorage: PasswordDatabaseStorage,
    private val userPreferences: UserPreferences,
    private val vaultCipher: VaultCipher,
    private val entryIdentity: PasswordEntryIdentity,
    private val tmpDir: String,
    private val sessionKey: suspend () -> VaultSessionKey,
    private val legacyKeyHandle: suspend () -> (() -> CryptoKey?),
    private val portableVaultFormat: PortableVaultFormat? = null,
    private val capture: (File) -> File = VaultStaging::capture,
) {

    private val reconcileMutex = Mutex()

    suspend fun executeReconcileAction(reconcileAction: ReconcileAction): Outcome<Unit> = reconcileMutex.withLock {
        when (reconcileAction) {
            ReconcileAction.Delete -> {
                // Only staged vaults. This directory is also k2k's upload temp dir, and it
                // requires its `.part` file to still be there when the transfer completes — wiping
                // the directory made an unrelated push fail with a 400 the peer could not explain.
                val user = userPreferences.getUser() as? AppUser.LoggedIn
                File(tmpDir).listFiles()
                    ?.filter {
                        VaultStaging.isIncoming(it.name) ||
                            (user != null && VaultStaging.isStagedVault(it.name, user.userName))
                    }
                    ?.forEach { it.delete() }
                Outcome.Success(Unit)
            }

            else -> runCatching {
                val tmpDirFile = File(tmpDir)
                val user = userPreferences.getUser() as AppUser.LoggedIn
                val failures = mutableListOf<StagedFailure>()
                var newestFailure: StagedFailure? = null
                var vaultUpdated = false

                if (passwordDatabaseStorage.exists(user.userName)) {
                    // Captured by rename before a single byte is read, because the delete at the
                    // end of this block removes a file by name and the receive handler writes to
                    // that same name. A push landing mid-reconcile would otherwise be deleted
                    // unread, after k2k had already answered its sender 200. After the rename
                    // every decision here is about a file no other writer knows the name of, and
                    // a new arrival is simply the next reconcile's payload.
                    val oldestFirst = passwordDatabaseStorage.withStagingLock {
                        VaultStaging.oldestFirst(tmpDirFile, user.userName).mapNotNull { staged ->
                            runCatching { capture(staged) }.onFailure {
                                if (it is CancellationException) throw it
                                if (it is NoSuchFileException) return@mapNotNull null
                                KLogger.w { "reconcile: could not capture ${staged.name} (${it::class.simpleName})" }
                            }
                        }
                    } ?: return@runCatching Outcome.Error(
                        "Could not lock the vault. Try again.",
                        TransferFailure.GeneralTransferFailure,
                    )
                    val merging = reconcileAction == ReconcileAction.Merge
                    val pending = if (merging) oldestFirst else oldestFirst.asReversed()
                    pending.forEachIndexed { index, captured ->
                        var opened = false
                        val result = captured.mapCatching reconcile@{ newDb ->
                            val newEntries = entriesOf(newDb.readBytes(), allowEmpty = merging)
                            opened = true
                            if (!merging && vaultUpdated) {
                                // Publishing an older copy would rotate the user's original vault out of .bak.
                                check(newDb.delete())
                                return@reconcile
                            }
                            if (merging && newEntries.isEmpty()) {
                                // Keying the live rows by UUID can collapse twins even with nothing to merge.
                                entriesOf(passwordDatabaseStorage.read(user.userName))
                                check(newDb.delete())
                                return@reconcile
                            }
                            // Read, merge and publish under a compare-and-swap, retried - the shape
                            // LocalPasswordRepository.mutateVault uses for every other vault write.
                            // This path used to read the vault, spend a decrypt, a merge and an
                            // encrypt on it, and then write unconditionally: an entry saved in the
                            // foreground during those milliseconds was computed from bytes that were
                            // no longer the truth, and publishing anyway is how it disappeared.
                            var published = false
                            repeat(PUBLISH_ATTEMPTS) { attempt ->
                                if (published) return@repeat
                                val existing = passwordDatabaseStorage.read(user.userName)

                                val entries = if (merging) {
                                    val curEntries = entriesOf(existing)

                                    // Keyed on uuid, like LocalPasswordRepository.mergePasswordEntries:
                                    // on two migrated vaults the uuid is a relabelling of entryName, so
                                    // this is the same merge it has always been, and it stops being the
                                    // same one only for entries created after the upgrade.
                                    //
                                    // The pairwise decision is mergeEntry, shared with that method rather
                                    // than spelled out again here. This is the second of the two merge
                                    // sites, and every rule that has to hold whichever copy wins - the
                                    // tombstone check, the activity union, the createdAt minimum - is a
                                    // rule that used to have to be written into both arms of both sites
                                    // by hand, where an else arm that does nothing looks perfectly
                                    // correct. See mergeEntry's KDoc.
                                    val byUuid = curEntries.associateBy { it.uuid }.toMutableMap()
                                    for (pass in newEntries) {
                                        val existingEntry = byUuid[pass.uuid]
                                        byUuid[pass.uuid] = if (existingEntry == null) pass else mergeEntry(existingEntry, pass)
                                    }
                                    byUuid.values.toList()
                                        .withoutExpiredTombstones(Clock.System.now().toEpochMilliseconds())
                                        .sortedBy { it.entryName.lowercase() }
                                        .withDisplayOrdinals()
                                } else {
                                    // Overwrite: the staged rows verbatim, local activity and all - and
                                    // the peer's tombstones with them, because "take theirs" includes
                                    // their deletions. That is inherent to what Overwrite means, not a
                                    // gap this schema step missed; there is no local row left to union
                                    // against. Expiry is left to the next read, which reaps on a path
                                    // that already writes.
                                    newEntries
                                }

                                val key = sessionKey()
                                prepareReplacement(user.userName, existing, reconcileAction, key)
                                val newData = VaultJson.encodeToString(entries).encodeToByteArray()
                                val sealed = try {
                                    sealAndVerify(user.userName, newData, key)
                                } finally {
                                    newData.fill(0)
                                }
                                if (passwordDatabaseStorage.replaceIfUnchanged(user.userName, existing, sealed)) {
                                    published = true
                                    vaultUpdated = true
                                } else {
                                    KLogger.w {
                                        "reconcile: the vault changed underneath this action - applying it to the " +
                                            "newer copy instead (attempt ${attempt + 1})"
                                    }
                                }

                            }
                            // Never delete the staged copy on failure: it is the peer's vault, and
                            // the user asked for it to be applied. Reporting the failure leaves the
                            // action retryable; deleting would make the loss permanent.
                            check(published) {
                                "reconcile gave up after $PUBLISH_ATTEMPTS attempts - nothing was written"
                            }
                            check(newDb.delete())
                        }.onFailure {
                            if (it is CancellationException) throw it
                            val newDb = captured.getOrNull() ?: return@onFailure
                            KLogger.e { "failed to reconcile staged password database ${newDb.name} (${it::class.simpleName})" }
                        }
                        if (result.isFailure) {
                            val failure = when {
                                captured.isFailure -> StagedFailure.Other
                                result.exceptionOrNull() is EmptyOverwrite -> StagedFailure.Empty
                                !opened -> StagedFailure.Unreadable
                                else -> StagedFailure.Other
                            }
                            if (!merging && index == 0 && !vaultUpdated) {
                                newestFailure = failure
                            } else {
                                failures += failure
                            }
                        }
                    }
                }
                val failedCount = failures.size + if (newestFailure == null) 0 else 1
                when {
                    failedCount == 0 -> Outcome.Success(Unit)
                    vaultUpdated -> partialFailure(newestFailure, failures)
                    failedCount == 1 && newestFailure == StagedFailure.Empty -> Outcome.Error(
                        "The received vault was empty and was kept.",
                        TransferFailure.GeneralTransferFailure,
                    )
                    else -> Outcome.Error(
                        "Failed to reconcile $failedCount staged password database(s)",
                        TransferFailure.GeneralTransferFailure,
                    )
                }
            }.onFailure {
                if (it is CancellationException) throw it
                KLogger.e { "failed to reconcile password databases (${it::class.simpleName})" }
            }.getOrElse {
                Outcome.Error("failed to reconcile password databases", TransferFailure.GeneralTransferFailure)
            }
        }
    }

    private class EmptyOverwrite : IllegalStateException("empty overwrite payload")

    private enum class StagedFailure(val singular: String, val plural: String) {
        Empty("was empty and was kept.", "were empty and were kept."),
        Unreadable("could not be opened and was kept.", "could not be opened and were kept."),
        Other("still needs attention.", "still need attention."),
    }

    private fun partialFailure(newest: StagedFailure?, others: List<StagedFailure>): Outcome.Error {
        val message = buildString {
            if (newest == null) {
                append("Your vault was updated.")
            } else {
                append("Your vault was replaced by an older received vault. The newest one ")
                append(if (newest == StagedFailure.Other) "could not be applied and was kept." else newest.singular)
            }
            for ((reason, count) in others.groupingBy { it }.eachCount()) {
                if (count == 1) append(" 1 received vault ${reason.singular}")
                else append(" $count received vaults ${reason.plural}")
            }
        }
        return Outcome.Error(message, TransferFailure.PartialReconciliation)
    }

    /**
     * Is there anything for Merge or Overwrite to act on?
     *
     * The conditions the reconcile loop itself enters on: a logged-in user to name the vault, a live
     * vault to reconcile against, and a *regular file* under a name [VaultStaging.isStagedVault]
     * recognises. Answering true on anything looser would put up a prompt whose Merge and Overwrite
     * walk the loop without entering it and then report Success - the silent no-op that made a whole
     * class of reconciles look like they had worked.
     *
     * `isFile` rather than name alone: a *directory* under one of those names is not a vault,
     * and offering it would get it renamed to the working name and then failed on
     * `readBytes`. Nothing this app writes creates one, so this is a guard against the directory
     * being there for some reason outside the app, not against a path through it.
     *
     * The `exists` guard makes this deliberately narrower than Delete, which needs no live vault and
     * would clear a staged file without one. That asymmetry costs a leftover file in a state that
     * needs the vault to have gone missing under a still-valid credential record - and buys not
     * offering a prompt whose two consuming actions would both report Success having done nothing.
     * Merge and Overwrite refusing to run without a live vault is a gap in the action itself, not in
     * this predicate: "take theirs" ought to be exactly what a missing vault wants. Fixing it means
     * changing what the action does, so it is left for the decision that owns that.
     *
     * Reads the directory rather than a flag, because the file *is* the flag. Any separate record of
     * "a reconcile is pending" would be a second source of truth to keep in step with a file that
     * three different paths create, rename and delete.
     */
    suspend fun hasStagedVault(): Boolean {
        val user = userPreferences.getUser() as? AppUser.LoggedIn ?: return false
        if (!passwordDatabaseStorage.exists(user.userName)) return false
        return File(tmpDir).listFiles()
            ?.any { it.isFile && VaultStaging.isStagedVault(it.name, user.userName) } == true
    }

    /**
     * Drop the staged vault [record] describes, when the live vault already carries all of it.
     * Authority is [record]'s attribution; content is the second guard and could never be the first.
     */
    suspend fun dropStagedVaultIfRedundant(record: StagedPush): Boolean {
        val user = userPreferences.getUser() as? AppUser.LoggedIn ?: return false
        if (!passwordDatabaseStorage.exists(user.userName)) return false
        val staged = File(tmpDir, VaultStaging.INBOUND_VAULT)
        if (!staged.isFile) return false
        val claimed = runCatching {
            passwordDatabaseStorage.withStagingLock { VaultStaging.claimForCheck(staged) }
        }.onFailure {
            if (it is CancellationException) throw it
            KLogger.d { "staged vault check: nothing to claim" }
        }.getOrNull() ?: return false

        val redundant = runCatching {
            claimed.length() == record.length && claimed.lastModified() == record.mtime &&
                subsumedByLiveVault(claimed, user.userName)
        }.onFailure {
            if (it is CancellationException) throw it
            KLogger.e { "staged vault check failed; leaving the staged copy for the user (${it::class.simpleName})" }
        }.getOrDefault(false)

        if (!redundant) {
            restoreClaimed(claimed)
            return false
        }
        return claimed.delete()
    }

    /** Would the Merge site's own [mergeEntry] change anything? `id` is a display ordinal, excluded. */
    private suspend fun subsumedByLiveVault(claimed: File, userName: String): Boolean {
        val staged = entriesOf(claimed.readBytes())
        if (staged.isEmpty()) return true
        val live = LiveVaultEntries(entriesOf(passwordDatabaseStorage.read(userName)))
        return live.subsumes(staged)
    }

    private suspend fun prepareReplacement(
        username: String,
        existing: ByteArray,
        action: ReconcileAction,
        key: VaultSessionKey,
    ) {
        val portable = portableVaultFormat
        val kind = portable?.kind(existing) ?: VaultKind.NotPortable
        val unreadable = if (existing.isNotEmpty() && action == ReconcileAction.Overwrite) {
            try {
                openVault(existing).fill(0)
                false
            } catch (failure: Exception) {
                if (failure is CancellationException) throw failure
                true
            }
        } else false

        portable?.prepareSeal(username, key)
        when {
            unreadable -> {
                checkNotNull(passwordDatabaseStorage.retainPreMigration(username, existing, VaultCopy.Unreadable))
            }
            kind == VaultKind.LegacyRsa -> passwordDatabaseStorage.retainPreMigration(username, existing, VaultCopy.LegacyRsa)
            kind == VaultKind.NotPortable && existing.isNotEmpty() &&
                (portable != null || !isSuiteFiveVault(existing)) -> {
                try {
                    passwordDatabaseStorage.retainPreMigration(username, existing)
                } catch (failure: Exception) {
                    if (failure is CancellationException || action == ReconcileAction.Merge) throw failure
                    KLogger.w { "reconcile could not retain the legacy vault (${failure::class.simpleName})" }
                }
            }
        }
    }

    /**
     * Both sides go through here before anything is keyed or written. A staged file can come from a
     * build without a uuid field: taking its rows verbatim would publish entries without an identity
     * and hand the next rename a duplicate. Deriving here reaches the values the peer derives itself.
     * It can also be one field ahead of this build, hence the lenient [VaultJson].
     */
    private suspend fun entriesOf(sealed: ByteArray, allowEmpty: Boolean = true): List<PasswordEntry> {
        if (!allowEmpty && sealed.isEmpty()) throw EmptyOverwrite()
        val plaintext = openVault(sealed)
        try {
            if (plaintext.isEmpty()) {
                if (!allowEmpty) throw EmptyOverwrite()
                return emptyList()
            }
            return entryIdentity.stabilize(VaultJson.decodeFromString<List<PasswordEntry>>(plaintext.decodeToString()))
        } finally {
            plaintext.fill(0)
        }
    }

    private fun restoreClaimed(claimed: File) {
        runCatching {
            passwordDatabaseStorage.withStagingLock { VaultStaging.restoreClaimed(claimed) }
        }.onFailure {
            if (it is CancellationException) throw it
            KLogger.w { "staged vault check: the slot was taken; the copy stays as ${claimed.name}" }
        }
    }

    /**
     * Decrypt a vault-shaped blob — the live vault, or a staged inbound copy — of any generation.
     *
     * The legacy RSA key is resolved lazily and only for pre-suite-5 bytes, so the ordinary path
     * never opens the PKCS#12 identity store. It is resolved through `runCatching` because the
     * definition takes two parameters and fails rather than returning null on a scope login never
     * warmed; either way the answer is "no legacy key", which `decryptVault` reports as a typed
     * failure instead of a crash.
     */
    suspend fun openVault(bytes: ByteArray): ByteArray {
        if (portableVaultFormat != null && portableVaultFormat.kind(bytes) != VaultKind.NotPortable) {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            return portableVaultFormat.open(user.userName, bytes, sessionKey())
        }
        val legacyKey = legacyKeyHandle()
        return vaultCipher.decryptVault(bytes, sessionKey(), legacyKey).plaintext
    }

    /**
     * Seal, then reopen what was sealed and check it round-trips, before anything is published.
     *
     * The same guard [ai.passman.platform.repository.LocalPasswordRepository] applies to its own
     * writes, and for the same reason: a vault that cannot be reopened is indistinguishable from a
     * good one until the next login, by which point the vault it replaced is gone. This path is the
     * other writer of the live vault, so it owes the user the identical guarantee.
     */
    private fun sealAndVerify(username: String, plaintext: ByteArray, session: VaultSessionKey): ByteArray {
        portableVaultFormat?.let { return it.sealAndVerify(username, plaintext, session) }
        val sealed = vaultCipher.encryptVault(plaintext, session)
        val reopened = vaultCipher.decryptVault(sealed, session) { null }.plaintext
        try {
            check(reopened.contentEquals(plaintext)) { "sealed vault content changed" }
            return sealed
        } finally {
            reopened.fill(0)
        }
    }

    private fun isSuiteFiveVault(bytes: ByteArray): Boolean =
        bytes.size > SUITE_OFFSET &&
            bytes[0] == 'P'.code.toByte() && bytes[1] == 'M'.code.toByte() &&
            bytes[2] == 'N'.code.toByte() && bytes[3] == 'V'.code.toByte() &&
            bytes[SUITE_OFFSET] == SUITE_VAULT

    private companion object {
        /**
         * Mirrors `LocalPasswordRepository.PUBLISH_ATTEMPTS`, which is file-private there. Three
         * losses in a row against a single foreground save is not contention, it is a bug worth
         * failing on.
         */
        const val PUBLISH_ATTEMPTS = 3

        /** Mirrors `PasswordVaultCipher`'s header layout; only used to decide "is this already v5?". */
        const val SUITE_OFFSET = 5
        const val SUITE_VAULT: Byte = 5
    }
}
