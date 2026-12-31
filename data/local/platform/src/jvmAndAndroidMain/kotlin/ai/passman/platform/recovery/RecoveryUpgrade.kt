package ai.passman.platform.recovery

import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.platform.repository.convertVault
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.storage.VaultCopy
import ai.passman.platform.vault.CmsKekVaultCodec
import ai.passman.platform.vault.NewerRecoveryRecordRequired
import ai.passman.platform.vault.PortableVaultFormat
import ai.passman.platform.vault.VaultKind
import ai.passman.platform.vault.sealAndVerify
import java.io.IOException

private const val RESEAL_ATTEMPTS = 3

internal class RecoveryUpgrade(
    private val recovery: JvmPortableVaultRecovery,
    private val format: PortableVaultFormat,
    private val storage: PasswordDatabaseStorage,
) {
    class Proposal(val before: JvmPortableVaultRecovery.Snapshot, val phrase: String)

    fun upgrade(username: String, key: VaultSessionKey): PortableVaultAccess =
        commit(username, key, propose(username, key))

    fun propose(username: String, key: VaultSessionKey): Proposal {
        check(storage.exists(username)) { "no vault to upgrade" }
        val live = storage.read(username)
        when (format.kind(live)) {
            VaultKind.LegacyRsa -> convert(username, key, live)
            VaultKind.Current -> {
                format.open(username, live, key).fill(0)
                recovery.existingRecordForSeal(username, key)
            }
            VaultKind.NotPortable -> error("Open your password list first")
        }

        val before = recovery.snapshot(username, key)
        val record = before.record
        check(record.version == RecoveryRecord.VERSION)
        // Check the exact record we will pin for confirmation, even if a peer just changed it.
        val result = CmsKekVaultCodec.open(storage.read(username), listOfNotNull(record.secret, record.legacySecret))
        if (result == CmsKekVaultCodec.Refused.KeyUnwrapFailed) throw NewerRecoveryRecordRequired()
        check(result is CmsKekVaultCodec.Opened) { "cannot open vault for upgrade" }
        result.plaintext.fill(0)
        val phrase = if (record.format == RecoveryRecord.BIP39) record.secret else recovery.newPhrase()
        return Proposal(before, phrase)
    }

    private fun convert(username: String, key: VaultSessionKey, live: ByteArray) {
        val plaintext = format.open(username, live, key)
        try {
            val converted = storage.convertVault(
                username, live, plaintext, VaultCopy.LegacyRsa,
                prepare = { recovery.existingRecordForSeal(username, key) },
                sealAndVerify = { format.sealAndVerify(username, plaintext, key) },
                open = { format.open(username, it, key) },
            )
            check(converted) { "vault conversion failed" }
        } catch (_: IOException) {
            error("vault conversion failed")
        } finally {
            plaintext.fill(0)
        }
    }

    fun commit(username: String, key: VaultSessionKey, proposal: Proposal): PortableVaultAccess {
        recovery.commitPhrase(username, key, proposal.before, proposal.phrase)
        // No artifact lock across the vault write. A concurrent save wins or is retried.
        repeat(RESEAL_ATTEMPTS) {
            val live = storage.read(username)
            val plaintext = format.open(username, live, key)
            val replacement = try {
                if (format.kind(live) == VaultKind.LegacyRsa) {
                    // An old backup may have been restored since the proposal.
                    recovery.existingRecordForSeal(username, key)
                    storage.retainPreMigration(username, live, VaultCopy.LegacyRsa)
                }
                format.sealAndVerify(username, plaintext, key)
            } finally {
                plaintext.fill(0)
            }
            val published = try {
                storage.withExclusiveLock { storage.replaceIfUnchanged(username, live, replacement) }
            } catch (_: IOException) {
                error("vault reseal failed")
            }
            if (published == true) {
                val verified = CmsKekVaultCodec.open(storage.read(username), listOf(proposal.phrase))
                check(verified is CmsKekVaultCodec.Opened) { "the vault does not open with the new phrase" }
                verified.plaintext.fill(0)
                val access = recovery.access(username, key)
                check(access.recoveryPassword == proposal.phrase) { "recovery record changed during upgrade" }
                return access
            }
        }
        error("could not publish the resealed vault")
    }
}
