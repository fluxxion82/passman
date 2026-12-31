package ai.passman.platform.recovery

import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.crypto.io.ArtifactDirectoryLock
import ai.passman.crypto.io.DurableFiles
import ai.passman.crypto.keyring.KeyFileEnvelope
import ai.passman.crypto.keyring.KeyFilePurpose
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.PortableVaultStatus
import ai.passman.platform.crypto.SecureRandomService
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.platform.vault.CmsKekVaultCodec
import ai.passman.platform.vault.MissingRecoveryRecord
import ai.passman.platform.vault.UnreadableRecoveryRecord
import ai.passman.platform.vault.VaultKind
import ai.passman.platform.vault.openLegacyVault
import ai.passman.platform.vault.vaultKind
import ai.passman.repo.Platform
import ai.passman.repo.io.SecureFiles
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Base64
import kotlin.coroutines.cancellation.CancellationException

class JvmPortableVaultRecovery(
    private val platform: Platform,
    private val random: SecureRandomService,
) {
    fun access(username: String, sessionKey: VaultSessionKey): PortableVaultAccess {
        val record = readRecord(username, sessionKey)
        return PortableVaultAccess(
            profileDirectory = directory(username).absolutePath,
            status = status(username, sessionKey, record),
            pkcs12Path = p12File(username).takeIf { it.isFile }?.absolutePath,
            certificatePath = certificateFile(username).takeIf { it.isFile }?.absolutePath,
            vaultPath = vaultFile(username).absolutePath,
            recoveryPassword = record.secret,
            previousRecoveryPassword = record.legacySecret,
            recoveryFormat = record.recoveryFormat,
        )
    }

    private fun status(
        username: String,
        sessionKey: VaultSessionKey,
        record: RecoveryRecord,
    ): PortableVaultStatus = try {
        val bytes = vaultFile(username).readBytes()
        when (vaultKind(bytes)) {
            VaultKind.Current -> when {
                opensWith(bytes, record.secret) -> PortableVaultStatus.Ready
                record.legacySecret != null && opensWith(bytes, record.legacySecret) -> PortableVaultStatus.UpgradePending
                else -> PortableVaultStatus.Unreadable
            }
            VaultKind.LegacyRsa -> {
                openLegacyVault(bytes, open(username, sessionKey)).fill(0)
                PortableVaultStatus.NeedsP12
            }
            // A truncated CMS sequence can lose its content type.
            VaultKind.NotPortable -> if (bytes.isEmpty() || bytes[0] == 0x30.toByte()) {
                PortableVaultStatus.Unreadable
            } else {
                PortableVaultStatus.NotConverted
            }
        }
    } catch (failure: Exception) {
        if (failure is CancellationException) throw failure
        // A damaged live vault must not hide the password for a backup.
        PortableVaultStatus.Unreadable
    }

    internal fun opensWith(bytes: ByteArray, secret: String): Boolean {
        val result = CmsKekVaultCodec.open(bytes, listOf(secret))
        if (result !is CmsKekVaultCodec.Opened) return false
        result.plaintext.fill(0)
        return true
    }

    internal fun recordForSeal(username: String, sessionKey: VaultSessionKey): RecoveryRecord {
        val target = materialFile(username).toPath()
        if (Files.notExists(target, NOFOLLOW_LINKS)) {
            checkCreationAllowed(username)
            return ArtifactDirectoryLock.withLock(directory(username)) {
                if (Files.notExists(target, NOFOLLOW_LINKS)) {
                    checkCreationAllowed(username)
                    val record = RecoveryRecord(RecoveryRecord.BIP39, newPhrase())
                    val published = publishNewRecord(username, record, sessionKey)
                    if (published.version == RecoveryRecord.VERSION) return@withLock published
                }
                existingRecordForSeal(username, sessionKey)
            }
        }
        return existingRecordForSeal(username, sessionKey)
    }

    private fun checkCreationAllowed(username: String) {
        check(Files.notExists(p12File(username).toPath(), NOFOLLOW_LINKS) &&
            Files.notExists(certificateFile(username).toPath(), NOFOLLOW_LINKS)) {
            "missing recovery record for existing recovery files"
        }
        val vault = vaultFile(username)
        check(Files.notExists(vault.toPath(), NOFOLLOW_LINKS) ||
            (Files.isRegularFile(vault.toPath(), NOFOLLOW_LINKS) && vaultKind(vault.readBytes()) == VaultKind.NotPortable)) {
            "missing recovery record for existing vault"
        }
    }

    internal fun existingRecordForSeal(username: String, sessionKey: VaultSessionKey): RecoveryRecord {
        val current = readRecord(username, sessionKey)
        if (current.version == RecoveryRecord.VERSION) return current
        val raised = raiseRecord(username, sessionKey)
        check(raised.version == RecoveryRecord.VERSION) { "recovery record was not raised" }
        return raised
    }

    internal fun newPhrase(): String = Bip39RecoveryPhrase.generate(random)

    internal fun snapshot(username: String, sessionKey: VaultSessionKey): Snapshot {
        val file = materialFile(username)
        if (Files.notExists(file.toPath(), NOFOLLOW_LINKS)) {
            val vault = vaultFile(username)
            val kind = if (Files.notExists(vault.toPath(), NOFOLLOW_LINKS)) {
                VaultKind.NotPortable
            } else {
                vaultKind(vault.readBytes())
            }
            throw MissingRecoveryRecord(kind)
        }
        val bytes = file.readBytes()
        return Snapshot(bytes, unseal(username, sessionKey, bytes))
    }

    internal class Snapshot(val bytes: ByteArray, val record: RecoveryRecord)

    internal fun commitPhrase(username: String, sessionKey: VaultSessionKey, before: ByteArray, phrase: String) {
        ArtifactDirectoryLock.withStrictLock(directory(username)) {
            val stored = snapshot(username, sessionKey)
            check(stored.bytes.contentEquals(before)) { "recovery record changed during upgrade" }
            val old = stored.record
            check(old.version == RecoveryRecord.VERSION)
            if (old.format == RecoveryRecord.BIP39) {
                check(old.secret == phrase)
                return@withStrictLock
            }
            val next = RecoveryRecord(RecoveryRecord.BIP39, phrase, old.secret, old.legacyCertPin)
            try {
                stageRecord(username, next, sessionKey) { target, temporary ->
                    Files.move(temporary.toPath(), target.toPath(), ATOMIC_MOVE, REPLACE_EXISTING)
                }
            } catch (failure: Exception) {
                if (failure is CancellationException) throw failure
                // The rename may have completed. The on-disk record decides.
            }
            val actual = readRecord(username, sessionKey)
            check(actual.version == RecoveryRecord.VERSION && actual.format == next.format &&
                actual.secret == next.secret && actual.legacySecret == next.legacySecret &&
                actual.legacyCertPin == next.legacyCertPin) { "recovery phrase was not stored" }
        }
    }

    // Reviewing copies must never restore or replace a P12.
    internal fun readPinnedMaterial(username: String, record: RecoveryRecord): RecoveryKeyMaterial =
        pinnedMaterial(keyStore(username, record.p12Password), record)

    internal fun open(username: String, sessionKey: VaultSessionKey): RecoveryKeyMaterial {
        val record = readRecord(username, sessionKey)
        val store = try {
            keyStore(username, record.p12Password)
        } catch (failure: Exception) {
            if (!backupFile(username).isFile) throw failure
            return restoreBackup(username, sessionKey)
        }
        return pinnedMaterial(store, record)
    }

    internal fun readRecord(username: String, sessionKey: VaultSessionKey): RecoveryRecord =
        snapshot(username, sessionKey).record

    private fun unseal(username: String, sessionKey: VaultSessionKey, bytes: ByteArray): RecoveryRecord {
        val record = try {
            KeyFileEnvelope.open(bytes, KeyFilePurpose.RECOVERY_PASSWORD, sessionKey)
        } catch (failure: Exception) {
            if (failure is CancellationException) throw failure
            throw UnreadableRecoveryRecord(
                "cannot open ${materialFile(username).name} for $username: the record is sealed under this " +
                    "device's master key and this copy does not open. Most likely a keystore sync from before " +
                    "the recovery-file exclusions replaced it — along with ${p12File(username).name} and " +
                    "${certificateFile(username).name} — with a peer's device-sealed copies. " +
                    "Keep the files, restore them from a backup, or open the vault file with the saved phrase.",
                failure,
            )
        }
        return try {
            decodeRecord(record)
        } finally {
            record.fill(0)
        }
    }

    private fun pinnedMaterial(store: KeyStore, record: RecoveryRecord): RecoveryKeyMaterial {
        val certificate = store.getCertificate(ALIAS) as? X509Certificate
            ?: error("portable recovery P12 has no certificate")
        val expected = checkNotNull(record.legacyCertPin) { "portable recovery record has no certificate pin" }
        val pin = Base64.getDecoder().decode(expected)
        try {
            check(MessageDigest.getInstance("SHA-256").digest(certificate.encoded).contentEquals(pin)) {
                "portable recovery certificate does not match its keyring pin"
            }
        } finally {
            pin.fill(0)
        }
        val privateKey = withPassword(record.p12Password) { store.getKey(ALIAS, it) as? PrivateKey }
            ?: error("portable recovery P12 has no private key")
        return RecoveryKeyMaterial(record.secret, privateKey, certificate)
    }

    private inline fun <T> withPassword(password: String, block: (CharArray) -> T): T {
        val chars = password.toCharArray()
        try {
            return block(chars)
        } finally {
            chars.fill(0.toChar())
        }
    }

    private fun keyStore(username: String, password: String): KeyStore = keyStore(p12File(username), password)

    private fun keyStore(file: File, password: String): KeyStore {
        ensureBouncyCastle()
        return KeyStore.getInstance("PKCS12", BouncyCastleRegistry.provider).apply {
            file.inputStream().use { stream -> withPassword(password) { load(stream, it) } }
        }
    }

    private fun keyStore(bytes: ByteArray, password: String): KeyStore {
        ensureBouncyCastle()
        return KeyStore.getInstance("PKCS12", BouncyCastleRegistry.provider).apply {
            ByteArrayInputStream(bytes).use { stream -> withPassword(password) { load(stream, it) } }
        }
    }

    internal fun raiseRecord(username: String, sessionKey: VaultSessionKey): RecoveryRecord =
        ArtifactDirectoryLock.withLock(directory(username)) {
            val current = readRecord(username, sessionKey)
            if (current.version == RecoveryRecord.VERSION) return@withLock current

            stageRecord(username, current, sessionKey) { target, temporary ->
                // A failed raise must leave the old record intact.
                Files.move(temporary.toPath(), target.toPath(), ATOMIC_MOVE, REPLACE_EXISTING)
            }
            readRecord(username, sessionKey)
        }

    internal fun publishNewRecord(
        username: String,
        record: RecoveryRecord,
        sessionKey: VaultSessionKey,
        link: (File, File) -> Unit = { target, temporary -> Files.createLink(target.toPath(), temporary.toPath()) },
    ): RecoveryRecord = ArtifactDirectoryLock.withLock(directory(username)) {
        stageRecord(username, record, sessionKey) { target, temporary ->
            try {
                link(target, temporary)
            } catch (_: FileAlreadyExistsException) {
                // The on-disk record wins.
            } catch (_: UnsupportedOperationException) {
                renameIfAbsent(temporary, target)
            } catch (_: SecurityException) {
                renameIfAbsent(temporary, target)
            } catch (_: IOException) {
                renameIfAbsent(temporary, target)
            }
        }
        readRecord(username, sessionKey)
    }

    private fun renameIfAbsent(temporary: File, target: File) {
        if (Files.notExists(target.toPath(), NOFOLLOW_LINKS)) {
            Files.move(temporary.toPath(), target.toPath(), ATOMIC_MOVE)
        }
    }

    private fun stageRecord(
        username: String,
        record: RecoveryRecord,
        sessionKey: VaultSessionKey,
        publish: (File, File) -> Unit,
    ) {
        val bytes = record.encodeV3()
        val sealed = try {
            KeyFileEnvelope.seal(bytes, KeyFilePurpose.RECOVERY_PASSWORD, sessionKey)
        } finally {
            bytes.fill(0)
        }
        val target = materialFile(username)
        try {
            withSyncedTempFile(target, sealed) { temporary -> publish(target, temporary) }
            DurableFiles.syncDirectory(target.parentFile)
        } finally {
            sealed.fill(0)
        }
    }

    private fun restoreBackup(username: String, sessionKey: VaultSessionKey): RecoveryKeyMaterial =
        ArtifactDirectoryLock.withLock(directory(username)) {
            // Another reader or an upgrade may have finished while we waited.
            val record = readRecord(username, sessionKey)
            val store = try {
                keyStore(username, record.p12Password)
            } catch (failure: Exception) {
                val backup = backupFile(username)
                if (!backup.isFile) throw failure
                val bytes = backup.readBytes()
                try {
                    val material = pinnedMaterial(keyStore(bytes, record.p12Password), record)
                    writeAtomicallyLocked(p12File(username), bytes)
                    backup.delete()
                    return@withLock material
                } finally {
                    bytes.fill(0)
                }
            }
            pinnedMaterial(store, record)
        }

    private fun decodeRecord(bytes: ByteArray): RecoveryRecord {
        if (bytes.isNotEmpty() && bytes[0] == RecoveryRecord.VERSION) return RecoveryRecord.decodeV3(bytes)
        require(bytes.size >= 2 + PIN_BYTES) { "invalid portable recovery record" }
        val format = when (bytes[0]) {
            LEGACY_RECORD_VERSION -> RecoveryRecord.BASE64_URL
            BIP39_RECORD_VERSION -> RecoveryRecord.BIP39
            else -> error("invalid portable recovery record")
        }
        val passwordLength = bytes[1].toInt() and 0xFF
        require(bytes.size == 2 + passwordLength + PIN_BYTES) { "invalid portable recovery record length" }
        val pin = bytes.copyOfRange(2 + passwordLength, bytes.size)
        try {
            return RecoveryRecord(
                format = format,
                secret = bytes.decodeToString(2, 2 + passwordLength),
                legacyCertPin = Base64.getEncoder().encodeToString(pin),
                version = bytes[0],
            )
        } finally {
            pin.fill(0)
        }
    }

    private fun writeAtomicallyLocked(target: File, bytes: ByteArray) {
        withSyncedTempFile(target, bytes) { temporary ->
            DurableFiles.replace(temporary, target)
            SecureFiles.ownerOnly(target)
        }
    }

    private fun withSyncedTempFile(target: File, bytes: ByteArray, publish: (File) -> Unit) {
        val parent = checkNotNull(target.parentFile)
        parent.mkdirs()
        SecureFiles.ownerOnlyDir(parent)
        val temporary = SecureFiles.ownerOnlyTempFile("${target.name}.", ".tmp", parent)
        try {
            temporary.outputStream().use { output ->
                output.write(bytes)
                output.flush()
                output.fd.sync()
            }
            publish(temporary)
        } finally {
            temporary.delete()
        }
    }

    // All four filenames come from DirectoryBundler, which excludes them from keystore sync
    // bundles in both directions ([DirectoryBundler.syncExclusions]): the record is sealed under
    // this device's master key and the keypair is this device's own, so a peer's copy arriving
    // over any of them would silently break this device's portable recovery. Building the names
    // from the exclusion constants is what keeps the writer and the filter from drifting apart.
    private fun directory(username: String) = File("${platform.getLocalPath()}/keystore/$username")
    private fun p12File(username: String) = File(directory(username), DirectoryBundler.portableRecoveryP12Name(username))
    private fun certificateFile(username: String) =
        File(directory(username), DirectoryBundler.portableRecoveryCertificateName(username))
    private fun materialFile(username: String) =
        File(directory(username), DirectoryBundler.PORTABLE_RECOVERY_RECORD_FILE_NAME)
    // This deliberately has no `.p12` extension, so it is never presented as a selectable keystore.
    private fun backupFile(username: String) =
        File(directory(username), DirectoryBundler.PORTABLE_RECOVERY_BACKUP_FILE_NAME)
    // The bytes retain the existing database filename so migration does not also relocate a live
    // database.  Settings exposes this exact absolute path; its contents become DER CMS.
    private fun vaultFile(username: String) =
        File("${platform.getLocalPath()}/database/${username.hashCode()}_encrypted_passman.database")

    internal class RecoveryKeyMaterial(
        val password: String,
        val privateKey: PrivateKey,
        val certificate: X509Certificate,
    )

    /** Registration and by-name resolution both go through the one guard. See [BouncyCastleRegistry]. */
    private fun ensureBouncyCastle() = BouncyCastleRegistry.ensureRegistered()

    private companion object {
        const val ALIAS = "passmanRecovery"
        const val PIN_BYTES = RecoveryRecord.PIN_BYTES
        const val LEGACY_RECORD_VERSION: Byte = 1
        const val BIP39_RECORD_VERSION: Byte = 2
    }
}
