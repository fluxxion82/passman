package ai.passman.repo.repositories

import ai.passman.crypto.Crypto
import ai.passman.crypto.CryptoKey
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.crypto.io.ArtifactDirectoryLock
import ai.passman.crypto.io.DurableFiles
import ai.passman.crypto.vault.VaultSession
import ai.passman.keystore.KeystoreClient
import ai.passman.keystore.exception.KeystoreAliasConflict
import ai.passman.keystore.model.Keystore
import ai.passman.cache.KeyCacheManager
import ai.passman.cache.CachedKeystoreKey
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.platform.transfer.KeystoreTransferService
import ai.passman.repo.Platform
import ai.passman.repo.withOutputFile
import ai.passman.repo.withStagedOutputFile
import ai.passman.repo.di.KEYSTORE_CACHE
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY_HANDLE
import ai.passman.repo.di.PUBLIC_ENCRYPTION_KEY_HANDLE
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import ai.passman.cache.di.passmanSessionScope
import ai.passman.logging.KLogger
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.base.model.isSuccessful
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.crypto.model.EncryptedData
import ai.passman.domain.keystore.CreateKeyStore
import ai.passman.domain.keystore.DecryptAndVerifyFile
import ai.passman.domain.keystore.EncryptAndSignFile
import ai.passman.domain.keystore.exception.KeystoreFailure
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.keystore.model.SignedEncryptedFile
import ai.passman.domain.keystore.repository.KeystoreRepository
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.settings.exception.TransferFailure
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.repository.UserPreferences
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.security.GeneralSecurityException
import java.security.Key
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SignatureException
import java.util.*
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import org.koin.core.qualifier.named
import org.koin.mp.KoinPlatform

class LocalKeystoreRepository(
    private val platform: Platform,
    private val userPreferences: UserPreferences,
    private val keyStoreClient: KeystoreClient,
    private val coroutinesContextFacade: CoroutinesContextFacade,
    private val keystoreTransferService: KeystoreTransferService,
): KeystoreRepository {
    private data class FileStamp(val modified: FileTime, val size: Long, val fileKey: Any?)

    private fun stamp(file: File) = catchingCancellable {
        val attributes = Files.readAttributes(file.toPath(), BasicFileAttributes::class.java)
        FileStamp(attributes.lastModifiedTime(), attributes.size(), attributes.fileKey())
    }

    private class KeystoreSession(
        private val path: String,
        private val name: String,
        val stamp: FileStamp,
        store: KeyStore,
        entries: Map<String, CachedKeystoreKey>,
    ) {
        val file = File(path, name)
        private val scope = KoinPlatform.getKoin().createScope(
            "session-${UUID.randomUUID()}",
            named("keystoreCacheScope"),
        )
        val cache = scope.get<KeyCacheManager>(named(KEYSTORE_CACHE))

        init {
            cache.keyStore = store
            for ((alias, key) in entries) {
                cache.cacheKey(alias, key, name, path)
            }
        }

        // Cache entries use the exact spelling supplied at unlock, even for equivalent paths.
        fun getKey(alias: String) = cache.getKey(alias, name, path)

        fun close() {
            cache.clear()
            scope.close()
        }
    }

    // A lookup enables unlocking only for the login that started it. Overlapping unlocks return their
    // own aliases, but a newer completed unlock, a clear or the end of that login prevents publication.
    private val sessionLock = Any()
    private var unlockSessionId: String? = null
    private var clears = 0L
    private var activeSession: KeystoreSession? = null
    private var lastIssued = 0L
    private var lastSettled = 0L

    private val keystoreDir = "${platform.getLocalPath()}${File.separator}keystore${File.separator}"

    // Keep the output only on success in the caller, since withContext can discard the result on cancellation.
    // newOutputFile always creates a fresh name, so deleting this output cannot remove an earlier file.
    private suspend fun <T : Any> withFileOutput(
        operation: suspend (report: (File) -> Unit) -> Outcome<T>,
    ): Outcome<T> {
        var published: File? = null
        try {
            val result = operation { published = it }
            currentCoroutineContext().ensureActive()
            if (result.isSuccessful()) published = null
            return result
        } finally {
            published?.let { file ->
                val removed = catchingCancellable { file.delete() || !file.exists() }.getOrDefault(false)
                if (!removed) KLogger.e { "failed to delete unreported keystore output" }
            }
        }
    }

    private fun <T : Any> outputFor(
        sourcePath: String,
        appendName: String,
        report: (File) -> Unit,
        block: (File) -> Outcome<T>,
    ): Outcome<T> = withOutputFile(sourcePath, File(platform.cryptOutputPath(sourcePath)), appendName) { file ->
        block(file).also { if (it.isSuccessful()) report(file) }
    }

    /**
     * Run [block] holding `keystore/<userName>/`'s artifact-directory lock.
     *
     * Only the two paths that write the directory without going through [KeystoreClient] need this
     * — [importKeystoreFile] here, and nothing else. Every other write in this class delegates to
     * `JvmKeyStoreClient`, which takes the same lock itself, so wrapping again here would only nest
     * (harmlessly, since the lock is reentrant) and would put the exclusion in two places.
     */
    private fun <T> inKeystoreDirectory(userName: String, block: () -> T): T =
        ArtifactDirectoryLock.withLock(File("$keystoreDir$userName"), block)

    /**
     * Why a keystore may not be written at [destination], or null if it may.
     *
     * Two refusals, both resolved by the **filesystem** rather than compared as strings, because
     * every bypass of a name-level check found so far came from a name that was really a path.
     *
     * 1. **It must be a direct child of the account's own keystore directory.** A requested name is
     *    concatenated into a path (`File(folder, keystoreName)`), so `../bob/bob` was a keystore name
     *    that resolved into *another account's* directory and truncated `bob.pfx` — one user
     *    destroying another's RSA identity from the new-keystore form, while holding only their own
     *    directory's lock.
     * 2. **It must not be the account's identity store.** That file holds the RSA key the vault is
     *    sealed under and nothing else has a copy.
     *
     * `canonicalFile` is what makes both checks real. It normalises `..`, and on the filesystems this
     * ships on it resolves an existing file to its on-disk spelling — so `ALICE.pfx` and an NFD
     * spelling of `café.pfx` both canonicalise onto the identity store they would overwrite, which a
     * string comparison could not see. An earlier version of this guard compared names and folded
     * only case; it was bypassable by Unicode normal form on APFS, which is the default macOS
     * filesystem and the one the desktop app ships against.
     *
     * The identity store existing is what lets its spelling be resolved, and that is exactly the case
     * worth guarding: if it does not exist there is nothing to destroy.
     */
    private fun keystoreDestinationRefusal(destination: File, userName: String): String? {
        val directory = File("$keystoreDir$userName")
        val root = canonicalOf(directory)
        val target = canonicalOf(destination)
        if (target.parentFile != root) {
            return "a keystore name may not contain a path; use a plain name"
        }
        // A name that survives only as the extension. `""` and `"/"` both reduce to the hidden file
        // `.pfx`, which is a direct child and is not the identity store, so both checks below would
        // pass it — and `getAllKeystores` would list a keystore whose name is nothing at all.
        //
        // Matched exactly rather than by trimming. The first attempt stripped dots and spaces before
        // testing for empty, which also refused `"..."` — a name that produces `....pfx`, an odd but
        // perfectly valid file the user is entitled to create. A guard that refuses legitimate input
        // is a worse bug than the cosmetic one it was closing.
        if (target.name.equals(".pfx", ignoreCase = true)) {
            return "a keystore needs a name"
        }
        // Refused here rather than by the filesystem, which only complains after the RSA keygen has
        // already run and then reports a generic create failure.
        if (target.name.toByteArray().size > MAX_FILE_NAME_BYTES) {
            return "that name is too long"
        }
        // Everything sync refuses, refused here too — the identity store is one member of that set,
        // not the whole of it. Import used to check only the identity store, so a file named
        // `keyring.pmk`, `hybrid.key`, `mldsa.key` or `<user>.recovery.p12` was accepted: it
        // displaced this device's own identity material and left the master key unopenable, with
        // `getAllKeystores` never listing those names so the import looked like a no-op. Worse since
        // import began preserving what it replaces, because `restorePreserved` refuses excluded names
        // on the premise that an excluded file is never displaced — a premise import had falsified,
        // stranding the copy where only export could reach it.
        if (DirectoryBundler.exclusionsFor(directory, DirectoryBundler.syncExclusions(userName)).excludes(target)) {
            return "that name is reserved for this device's identity; choose another"
        }
        val identity = KeystoreClient.identityStoreName(userName)
        if (target == canonicalOf(File(directory, identity))) {
            return "that name is reserved for your account's identity; choose another"
        }
        // Belt and braces on top of the resolution above, matching how `unbundle` normalises an
        // inbound entry name. Windows folds `alice.pfx.` and `alice.pfx ` onto `alice.pfx`, and
        // whether canonicalisation reflects that is the platform's business, not something worth
        // depending on for the one file whose loss cannot be recovered. The comparison is
        // case-insensitive for the same reason it is in `unbundle`.
        if (target.name.trimEnd('.', ' ').equals(identity, ignoreCase = true)) {
            return "that name is reserved for your account's identity; choose another"
        }
        return null
    }

    /**
     * Whether [destination] holds a keystore worth refusing to replace.
     *
     * A zero-length file does not. A create that died before the durable write existed could leave an
     * empty `.pfx` behind, and refusing on existence alone would squat that name permanently with no
     * way back through the UI. A real PKCS#12 file is never zero bytes, so nothing legitimate is lost
     * by treating one as absent - the same reasoning `KeyFilePublishing` applies to its own husks.
     *
     * `isFile` as well as the length, so a *directory* of that name is not misread as a husk and
     * silently written over.
     */
    private fun occupiedByAKeystore(destination: File): Boolean =
        destination.exists() && !(destination.isFile && destination.length() == 0L)

    /** Filesystems typically stop at 255 bytes; the margin covers the ones that do not. */
    private val MAX_FILE_NAME_BYTES = 200

    /** Absolute is the fallback, never the raw path: a relative one resolves against the CWD. */
    private fun canonicalOf(file: File): File =
        runCatching { file.canonicalFile }.getOrElse { file.absoluteFile }

    override suspend fun createKeyStore(request: CreateKeyStore.CreateRequest): Outcome<KeyStoreInfo> =
        withContext(coroutinesContextFacade.io) {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            // keystoreDir already ends in a separator; appending another used to produce a
            // double-separator path that only worked because java.io.File normalizes it.
            val keystorePath = "$keystoreDir${user.userName}"
            // The returned name must carry the extension: getAllKeystores lists file names WITH
            // it, and callers compare the two.
            // Blank covers Unicode whitespace too, which `.pfx`-matching alone would let through as a
            // keystore whose name is an em space.
            if (request.keystoreName.isBlank()) {
                return@withContext Outcome.Error("a keystore needs a name", KeystoreFailure.CreateKeystore)
            }
            val fileName =
                if (request.keystoreName.endsWith(".pfx")) request.keystoreName else "${request.keystoreName}.pfx"
            // Resolved and refused before anything is generated or written - see
            // keystoreDestinationRefusal. Ordering the overwrite with a lock would not make it
            // survivable; the write simply must not happen.
            keystoreDestinationRefusal(File(keystorePath, fileName), user.userName)?.let { refusal ->
                KLogger.e { "refusing to create keystore \"${request.keystoreName}\": $refusal" }
                return@withContext Outcome.Error(refusal, KeystoreFailure.CreateKeystore)
            }
            // A courtesy, not the guarantee. The binding refusal is inside the client, under the
            // artifact lock, immediately before the write - this one only exists so the common case
            // reports "already exists" without first spending an RSA keygen the user never sees.
            // It cannot be authoritative here: the lock is not held yet, so a second create or an
            // inbound sync can land the same name between this check and that write.
            //
            // Deliberately not folded into keystoreDestinationRefusal, which is shared with import,
            // where an existing file is the normal case and is preserved rather than refused.
            if (occupiedByAKeystore(File(keystorePath, fileName))) {
                KLogger.e { "refusing to create keystore \"${request.keystoreName}\": name already in use" }
                return@withContext Outcome.Error(
                    "a keystore called \"${request.keystoreName}\" already exists",
                    KeystoreFailure.CreateKeystore,
                )
            }
            // One client call, one PKCS#12 store(): the key goes in before the file is first
            // written, and a failure anywhere leaves no empty store file behind.
            val result = keyStoreClient.createKeyStore(
                keystoreType = request.keystoreType,
                keystorePassword = request.keystorePassword,
                keystoreName = fileName,
                keystorePath = keystorePath,
                initialKey = KeystoreKey(
                    keyAlias = request.keyAlias,
                    keyPassword = request.aliasPassword,
                    keyAlgorithm = request.keyAlgorithm,
                ),
            )
            if (result.isSuccess) {
                Outcome.Success(
                    KeyStoreInfo(
                        path = keystorePath,
                        name = fileName,
                        keystorePassword = request.keystorePassword,
                        listOf(
                            KeystoreKey(
                                keyAlias = request.keyAlias,
                                keyPassword = request.aliasPassword,
                                keyAlgorithm = request.keyAlgorithm,
                            )
                        ),
                        type = KeyStoreType.PKCS12,
                    )
                )
            } else {
                Outcome.Error("failed to create key ring", KeystoreFailure.CreateKeystore)
            }
        }

    override suspend fun importKeystoreFile(filepath: String): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        runCatching {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            val source = Paths.get(filepath)
            val destinationPath = "$keystoreDir${user.userName}${File.separator}${source.fileName}"
            val destination = Paths.get(destinationPath)

            // Import keeps the source's own filename, so a file that happens to be called
            // `<user>.pfx` lands on the account's identity store and REPLACE_EXISTING destroys it.
            // Same refusal as createKeyStore, and for the same reason: the identity store is not a
            // keystore the user may replace by hand.
            keystoreDestinationRefusal(destination.toFile(), user.userName)?.let { refusal ->
                KLogger.e { "refusing to import \"${source.fileName}\": $refusal" }
                return@runCatching Outcome.Error(refusal, KeystoreFailure.CreateKeystore)
            }

            // Only the write is locked. Everything above inspected the SOURCE path, which is outside
            // the artifact directory, so there is no read here to keep atomic with it.
            inKeystoreDirectory(user.userName) {
                // The per-user dir otherwise only exists once a keystore has been saved; importing
                // into a fresh account must not depend on that.
                destination.parent?.let { Files.createDirectories(it) }
                // Same as the PGP import: the source's filename can land on a keystore already
                // there, and REPLACE_EXISTING destroyed it. Preserved instead, into the store the
                // recovery screen reads.
                // Staged first, displaced second, installed third - and the order is the fix.
                //
                // Preserving before reading the source meant that importing a file which IS the
                // destination destroyed it: the preserve renamed it into the conflict store and the
                // copy then read a path that no longer existed. `Files.copy(f, f)` had been a
                // harmless no-op before, so adding the preserve turned "pick the file you already
                // have" into data loss. Staging first also means a failed read - vanished source,
                // full disk, bad media - happens while the live file is still live.
                val staged = File.createTempFile(
                    "${destination.fileName}.",
                    DirectoryBundler.TEMP_FILE_SUFFIX,
                    destination.parent.toFile(),
                )
                try {
                    Files.copy(source, staged.toPath(), StandardCopyOption.REPLACE_EXISTING)
                    DirectoryBundler.preserveBeforeOverwriting(
                        File("$keystoreDir${user.userName}"),
                        source.fileName.toString(),
                    )
                    DurableFiles.replace(staged, destination.toFile())
                } finally {
                    staged.delete()
                }
            }

            closeIfFileChanged()
            Outcome.Success(Unit)
        }.onFailure {
            if (it is CancellationException) throw it
            KLogger.e(it) { "failed to copy import file" }
        }.getOrElse {
            Outcome.Error("failed to import file", PgpFailure.ImportKeyFailure)
        }
    }

    // Login and signup bind this key last. Logout closes the scope before clearing this repository.
    private fun isSessionLive(id: String): Boolean {
        val scope = KoinPlatform.getKoin().getScopeOrNull("session-$id") ?: return false
        return scope.getOrNull<VaultSession>(named(VAULT_SESSION_HANDLE))?.current != null
    }

    private suspend fun missingSessionError(): Outcome.Error? {
        if (isSessionLive(userPreferences.getSessionId())) return null
        return Outcome.Error("Sign in again to use this keystore.", KeystoreFailure.NoSession)
    }

    override suspend fun loadKeystore(path: String, name: String): KeystoreLookup {
        val clearsBefore = synchronized(sessionLock) { clears }
        val sessionId = userPreferences.getSessionId().takeIf(::isSessionLive)
        return withContext(coroutinesContextFacade.io) {
            val stores = listKeystores() ?: return@withContext KeystoreLookup.Unavailable
            val found = stores.find { it.path == path && it.name == name }
                ?: return@withContext KeystoreLookup.Absent
            synchronized(sessionLock) {
                if (sessionId != null && clears == clearsBefore && isSessionLive(sessionId)) {
                    unlockSessionId = sessionId
                    return@withContext KeystoreLookup.Found(found)
                }
            }
            KeystoreLookup.Found(found, unlockFailure = missingSessionError()?.cause)
        }
    }

    override suspend fun getAllKeystores(): List<KeyStoreInfo> = withContext(coroutinesContextFacade.io) {
        listKeystores().orEmpty()
    }

    /**
     * The user's keystores, or null when the directory refused to list.
     *
     * `listFiles` answers null for a directory it cannot open as well as for one that is not
     * there, and a keystore sync is a window where the difference matters: `preserveDisplaced`
     * renames the live file into the conflict store before `DurableFiles.replace` renames the
     * inbound one in, and a read landing in between must not be reported as a deletion. The
     * not-there case is separated out here so it still reads as an empty directory.
     */
    private suspend fun listKeystores(): List<KeyStoreInfo>? {
        val user = userPreferences.getUser() as AppUser.LoggedIn
        val keysPath = "$keystoreDir${user.userName}"
        val directory = File(keysPath)
        // Another account's store never outlives the switch, whatever kept it open.
        synchronized(sessionLock) { if (activeSession?.file?.parentFile != directory) replaceSession(null) }
        val keyFiles = directory.listFiles { file ->
            file.isFile &&
                file.name != "${user.userName}.pfx" &&
                file.name != DirectoryBundler.portableRecoveryP12Name(user.userName) &&
                file.extension in listOf("pfx", "jks", "bks", "p12", "pem", "kdb", "udb", "ss12", "keystore")
        }
        closeIfFileChanged()
        if (keyFiles == null) return if (directory.isDirectory) null else emptyList()

        return keyFiles.map {
            KeyStoreInfo(
                path = it.path.split(File.separator).dropLast(1).joinToString(File.separator.toString()),
                name = it.name,
                keystorePassword = "",
                keyList  = listOf(),
                type = KeyStoreType.PKCS12, // only working with this format for now
            )
        }
    }

    override suspend fun getAliases(path: String, keystoreName: String, password: String): Outcome<List<KeystoreKey>> {
        val (sessionId, ticket) = synchronized(sessionLock) {
            val id = unlockSessionId
            if (id == null || !isSessionLive(id)) null else id to ++lastIssued
        } ?: return missingSessionError()
            ?: Outcome.Error("no longer in keystore session", KeystoreFailure.GetAliasesFailure)
        return withContext(coroutinesContextFacade.io) {
            val file = File(path, keystoreName)
            val before = stamp(file).getOrNull()
            val keyStore = catchingCancellable {
                keyStoreClient.getKeyStoreInfo(Keystore(path, keystoreName, password)).getOrThrow()
            }.getOrNull()
            val entries = keyStore?.aliases()?.toList()?.associateWith { alias ->
                val publicKey = keyStore.getCertificate(alias)?.publicKey
                val algorithm = when {
                    publicKey?.algorithm == "RSA" -> KeystoreKeyAlgorithm.RSA
                    keyStore.entryInstanceOf(alias, KeyStore.SecretKeyEntry::class.java) -> KeystoreKeyAlgorithm.AES
                    else -> KeystoreKeyAlgorithm.UNKNOWN
                }
                CachedKeystoreKey(publicKey, algorithm)
            }.orEmpty()

            synchronized(sessionLock) {
                if (ticket > lastSettled) {
                    val after = stamp(file).getOrNull()
                    ensureActive()
                    lastSettled = ticket
                    when {
                        !isSessionLive(sessionId) -> replaceSession(null)
                        keyStore == null -> replaceSession(null)
                        before == null || before != after -> closeIfFileChanged()
                        else -> replaceSession(KeystoreSession(path, keystoreName, before, keyStore, entries))
                    }
                }
            }
            if (!isSessionLive(sessionId)) {
                missingSessionError()?.let { return@withContext it }
            }
            if (keyStore == null) {
                return@withContext Outcome.Error("Could not read the keystore aliases.", KeystoreFailure.GetAliasesFailure)
            }
            val keys = entries.map { (alias, key) ->
                KeystoreKey(keyAlias = alias, keyPassword = "", keyAlgorithm = key.algorithm)
            }
            Outcome.Success(keys)
        }
    }

    override suspend fun getKeystoreKey(
        keystorePath: String,
        keystoreName: String,
        alias: String
    ): KeystoreKey? =
        withContext(coroutinesContextFacade.io) {
            closeIfFileChanged()
            synchronized(sessionLock) {
                val cache = activeSession?.cache ?: return@withContext null
                val store = cache.keyStore ?: return@withContext null
                val key = cache.getKey(alias, keystoreName, keystorePath) ?: return@withContext null
                KeystoreKey(
                    keyAlias = alias,
                    keyPassword = "",
                    keyAlgorithm = key.algorithm,
                    supportedActions = supportedActions(store, alias),
                )
            }
        }

    private fun supportedActions(store: KeyStore, alias: String): Set<CryptAction> {
        val certificate = store.getCertificate(alias)
        if (certificate != null && certificate.publicKey.algorithm != "RSA") return emptySet()

        return when {
            store.entryInstanceOf(alias, KeyStore.PrivateKeyEntry::class.java) -> {
                if (certificate == null) setOf(CryptAction.DECRYPT, CryptAction.SIGN) else CryptAction.entries.toSet()
            }
            store.entryInstanceOf(alias, KeyStore.TrustedCertificateEntry::class.java) && certificate != null ->
                setOf(CryptAction.ENCRYPT, CryptAction.VERIFY)
            store.entryInstanceOf(alias, KeyStore.SecretKeyEntry::class.java) ->
                setOf(CryptAction.ENCRYPT, CryptAction.DECRYPT)
            else -> emptySet()
        }
    }

    override suspend fun updateKeystore(
        keystorePath: String,
        keystoreName: String,
        keystorePassword: String,
        newKeyAlias: String?,
        newKeyPassword: String?,
        newKeyAlgo: KeystoreKeyAlgorithm?
    ): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        KLogger.d {
            "updateKeystore: $keystorePath, name: $keystoreName, key: $newKeyAlias"
        }
        if (newKeyAlias?.isNotEmpty() == true) {
            val isAdded = keyStoreClient.addKeystoreKey(
                keystore = Keystore(
                    path = keystorePath,
                    name = keystoreName,
                    password = keystorePassword,
                ),
                keyAlias = newKeyAlias,
                keyPassword = newKeyPassword!!,
                // The caller's choice, which this used to accept and then discard: every key added
                // to an existing keystore came out RSA no matter what the screen offered. AES is
                // the fallback-free default only when nothing was chosen at all.
                algorithm = newKeyAlgo ?: KeystoreKeyAlgorithm.RSA,
            )
            closeIfFileChanged()
            if (isAdded.getOrNull() == true) return@withContext Outcome.Success(Unit)

            when (val failure = isAdded.exceptionOrNull()) {
                is CancellationException -> throw failure
                is KeystoreAliasConflict -> Outcome.Error(
                    "A key named \"${failure.alias}\" already exists in this keystore.",
                    KeystoreFailure.AliasAlreadyExists,
                )
                is FileNotFoundException -> Outcome.Error(
                    "Could not open the keystore file. Check that it still exists.",
                    KeystoreFailure.KeyGenerationFailure,
                )
                is IOException, is GeneralSecurityException -> Outcome.Error(
                    "Could not update the keystore. Check the password and file permissions.",
                    KeystoreFailure.KeyGenerationFailure,
                )
                else -> Outcome.Error(failure?.message ?: "Error adding key", KeystoreFailure.KeyGenerationFailure)
            }
        } else {
            Outcome.Error("Error adding key", KeystoreFailure.KeyGenerationFailure)
        }
    }

    // Both deletes report failure as `false` rather than by throwing, and both now go through the
    // artifact-directory lock, which CAN throw when the directory is busy. Neither caller is prepared
    // for that: `KeystoreDetailsViewModel.onDeleteKeystoreClicked` calls straight into
    // `viewModelScope.launch` with no runCatching, so an escaping exception is a crash where the
    // contract promised a `false` the screen already knows how to show. Translated here rather than
    // at each caller, since "could not get the lock" means exactly what `false` means: nothing was
    // deleted, try again.
    override suspend fun deleteKeystore(path: String, name: String, password: String): Boolean = withContext(coroutinesContextFacade.io) {
        val deleted = runCatching { keyStoreClient.deleteKeystore(Keystore(path, name, password)) }
            .getOrElse { failure ->
                if (failure is CancellationException) throw failure
                KLogger.e(failure) { "failed to delete keystore $name" }
                false
            }
        closeIfFileChanged()
        deleted
    }

    override suspend fun deleteKeystoreKey(path: String, name: String, password: String, keyAlias: String): Boolean =
        withContext(coroutinesContextFacade.io) {
            runCatching { keyStoreClient.deleteKeyStoreKey(Keystore(path, name, password), keyAlias) }
                .getOrElse { failure ->
                    if (failure is CancellationException) throw failure
                    KLogger.e(failure) { "failed to delete key $keyAlias from $name" }
                    false
                }
                .also { closeIfFileChanged() }
        }

    private suspend fun <T : Any> withKeyCache(
        path: String,
        name: String,
        operation: suspend (KeystoreSession) -> Outcome<T>,
    ): Outcome<T> {
        val session = closeIfFileChanged(File(path, name))
            ?: return missingSessionError() ?: Outcome.Error(
                "Could not read this key. Go back to the keystore list and open this keystore again.",
                KeystoreFailure.NotFound,
            )
        return operation(session)
    }

    private fun unwrapPrivateKey(
        keyCacheManager: KeyCacheManager,
        keyAlias: String,
        keyPassword: String,
    ): Outcome<Key> {
        val keyStore = keyCacheManager.keyStore
            ?: return Outcome.Error("Keystore not loaded", KeystoreFailure.NotFound)

        val unwrapped = keyStoreClient.unwrapKey(keyStore, keyAlias, keyPassword.toCharArray())
            ?: return Outcome.Error("Incorrect key password for '$keyAlias'", KeystoreFailure.KeyNotFound)

        return Outcome.Success(unwrapped)
    }

    private fun encryptionKey(
        session: KeystoreSession,
        keyAlias: String,
        keyPassword: String,
    ): Outcome<Key> {
        val cached = session.getKey(keyAlias)
            ?: return Outcome.Error("Could not find key", KeystoreFailure.KeyNotFound)

        return cached.publicKey?.let { Outcome.Success(it) }
            ?: unwrapPrivateKey(session.cache, keyAlias, keyPassword)
    }

    override suspend fun encryptText(
        keystorePath: String,
        keystoreName: String,
        keyAlias: String,
        keyPassword: String,
        cipherSalt: String,
        plainData: String,
    ): Outcome<EncryptedData> =
        withContext(coroutinesContextFacade.io) {
            withKeyCache(keystorePath, keystoreName) { session ->
                when (val key = encryptionKey(session, keyAlias, keyPassword)) {
                    is Outcome.Success -> keyStoreClient.encryptData(key.value, plainData, cipherSalt.encodeToByteArray())
                    is Outcome.Error -> key
                }
            }
        }

    override suspend fun encryptFile(
        keystorePath: String,
        keystoreName: String,
        keyAlias: String,
        keyPassword: String,
        cipherSalt: String,
        filePath: String,
    ): Outcome<EncryptedData> = withFileOutput { report ->
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                withKeyCache(keystorePath, keystoreName) { session ->
                    when (val key = encryptionKey(session, keyAlias, keyPassword)) {
                        is Outcome.Success -> {
                            outputFor(filePath, "encrypted", report) { newFile ->
                                keyStoreClient.encryptFile(filePath, newFile.absolutePath, key.value, cipherSalt.encodeToByteArray())
                            }
                        }
                        is Outcome.Error -> key
                    }
                }
            }.onFailure {
                KLogger.e(it) { "failed to encrypt file" }
            }.getOrNull() ?: Outcome.Error("failed to encrypt file", KeystoreFailure.EncryptFailure)
        }
    }

    override suspend fun decryptText(
        keystorePath: String,
        keystoreName: String,
        keyAlias: String,
        keyPassword: String,
        cipherSalt: String,
        cipherData: String
    ): Outcome<String> =
        withContext(coroutinesContextFacade.io) {
            withKeyCache(keystorePath, keystoreName) { session ->
                when (val r = unwrapPrivateKey(session.cache, keyAlias, keyPassword)) {
                    is Outcome.Success -> keyStoreClient.decryptData(r.value, cipherData, cipherSalt)
                    is Outcome.Error -> r
                }
            }
        }

    override suspend fun decryptFile(
        keystorePath: String,
        keystoreName: String,
        keyAlias: String,
        keyPassword: String,
        cipherSalt: String,
        filePath: String
    ): Outcome<String> = withFileOutput { report ->
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                withKeyCache(keystorePath, keystoreName) { session ->
                    when (val r = unwrapPrivateKey(session.cache, keyAlias, keyPassword)) {
                        is Outcome.Success -> {
                            outputFor(filePath, "decrypted", report) { newFile ->
                                keyStoreClient.decryptFile(r.value, cipherFilePath = filePath, newFile.absolutePath, cipherSalt, keyPassword)
                            }
                        }
                        is Outcome.Error -> r
                    }
                }
            }.onFailure {
                KLogger.e(it) { "failed to decrypt file" }
            }.getOrNull() ?: Outcome.Error("failed to decrypt file", KeystoreFailure.DecryptFailure)
        }
    }

    override suspend fun signText(
        keystorePath: String,
        keystoreName: String,
        keyAlias: String,
        data: String,
        password: String,
    ): Outcome<String> = sign(keystorePath, keystoreName, keyAlias, password, data, isFile = false)

    override suspend fun signFile(
        filePath: String,
        keystorePath: String,
        keystoreName: String,
        keyAlias: String,
        password: String,
    ): Outcome<String> = sign(keystorePath, keystoreName, keyAlias, password, filePath, isFile = true)

    private suspend fun sign(
        path: String,
        name: String,
        alias: String,
        password: String,
        input: String,
        isFile: Boolean,
    ): Outcome<String> = signatureOperation(path, name, signing = true, isFile = isFile) { session ->
        val key = when (val result = rsaPrivateKey(session.cache, alias, password, CryptAction.SIGN)) {
            is Outcome.Error -> return@signatureOperation result
            is Outcome.Success -> result.value
        }

        val signature = if (isFile) {
            keyStoreClient.signFile(input, key, password)
        } else {
            keyStoreClient.sign(key, input, password)
        }
        signatureResult(signature)
    }

    private fun rsaPrivateKey(
        cache: KeyCacheManager,
        alias: String,
        password: String,
        action: CryptAction,
    ): Outcome<PrivateKey> {
        val message = if (action == CryptAction.SIGN) {
            "This key cannot sign data."
        } else {
            "This key cannot perform this operation."
        }
        val unsupported = Outcome.Error(message, KeystoreFailure.UnsupportedKeyOperation)
        // A store that is no longer loaded says nothing about the key. Unwrapping reports that case.
        val store = cache.keyStore
        if (store != null && action !in supportedActions(store, alias)) return unsupported
        val key = when (val result = unwrapPrivateKey(cache, alias, password)) {
            is Outcome.Error -> return result
            is Outcome.Success -> result.value
        }
        if (key !is PrivateKey || key.algorithm != "RSA") return unsupported
        return Outcome.Success(key)
    }

    private fun signatureResult(signature: String?): Outcome<String> =
        if (signature.isNullOrEmpty()) {
            Outcome.Error("Signing failed.", KeystoreFailure.SignFailure)
        } else {
            Outcome.Success(signature)
        }

    override suspend fun verifySignature(
        keystorePath: String,
        keystoreName: String,
        keyAlias: String,
        data: String,
        signature: String,
    ): Outcome<Boolean> = verify(keystorePath, keystoreName, keyAlias, data, signature, isFile = false)

    override suspend fun verifySignatureFile(
        keystorePath: String,
        keystoreName: String,
        keyAlias: String,
        dataPath: String,
        signature: String,
    ): Outcome<Boolean> = verify(keystorePath, keystoreName, keyAlias, dataPath, signature, isFile = true)

    private suspend fun verify(
        path: String,
        name: String,
        alias: String,
        input: String,
        signature: String,
        isFile: Boolean,
    ): Outcome<Boolean> = signatureOperation(path, name, signing = false, isFile = isFile) { session ->
        val publicKey = session.getKey(alias)?.publicKey
            ?: return@signatureOperation Outcome.Error("Could not find the public key.", KeystoreFailure.KeyNotFound)
        val data = if (isFile) File(input).readBytes() else input.encodeToByteArray()
        Outcome.Success(keyStoreClient.verify(publicKey, data, signature))
    }

    private suspend fun <T : Any> signatureOperation(
        path: String,
        name: String,
        signing: Boolean,
        isFile: Boolean,
        operation: suspend (KeystoreSession) -> Outcome<T>,
    ): Outcome<T> = catchingCancellable {
        withContext(coroutinesContextFacade.io) {
            withKeyCache(path, name, operation)
        }
    }.getOrElse { failure ->
        when {
            isFile && (failure is IOException || failure is SecurityException) ->
                Outcome.Error("Could not read the selected file.", KeystoreFailure.FileUnavailable)
            !signing && failure is SignatureException ->
                Outcome.Error("The signature is malformed.", KeystoreFailure.MalformedSignature)
            signing -> Outcome.Error("Signing failed.", KeystoreFailure.SignFailure)
            else -> Outcome.Error("Signature verification failed.", KeystoreFailure.VerifyFailure)
        }
    }

    @OptIn(ExperimentalEncodingApi::class)
    override suspend fun encryptAndSignFile(request: EncryptAndSignFile.Request): Outcome<SignedEncryptedFile> =
        combinedFile(
            request.keystorePath, request.keystoreName, request.keyAlias, request.keyPassword, request.filePath,
            action = CryptAction.ENCRYPT_AND_SIGN,
            published = { result, file ->
                result.copy(encryptedData = result.encryptedData.copy(ciphertextOrPath = file.absolutePath))
            },
        ) { publicKey, privateKey, input, staging ->
            val encrypted = catchingCancellable {
                keyStoreClient.encryptBytes(publicKey, input, request.cipherSalt.encodeToByteArray())
            }.getOrElse {
                return@combinedFile Outcome.Error("Encryption failed.", KeystoreFailure.EncryptFailure)
            }
            staging.writeBytes(encrypted.bytes)
            when (val signed = signatureResult(keyStoreClient.signBytes(privateKey, encrypted.bytes))) {
                is Outcome.Error -> signed
                is Outcome.Success -> {
                    val data = EncryptedData(staging.absolutePath, Base64.encode(encrypted.nonce))
                    Outcome.Success(SignedEncryptedFile(data, signed.value))
                }
            }
        }

    override suspend fun decryptAndVerifyFile(request: DecryptAndVerifyFile.Request): Outcome<String> =
        combinedFile(
            request.keystorePath, request.keystoreName, request.keyAlias, request.keyPassword, request.filePath,
            action = CryptAction.DECRYPT_AND_VERIFY,
            published = { _, file -> file.absolutePath },
        ) { publicKey, privateKey, input, staging ->
            val plaintext = catchingCancellable {
                keyStoreClient.decryptBytes(privateKey, input, request.cipherSalt.encodeToByteArray())
            }.getOrElse {
                return@combinedFile Outcome.Error("Decryption failed.", KeystoreFailure.DecryptFailure)
            }
            if (keyStoreClient.verify(publicKey, input, request.signature)) {
                staging.writeBytes(plaintext)
                Outcome.Success(staging.absolutePath)
            } else {
                Outcome.Error(
                    "Signature is not valid. The decrypted output was not kept.",
                    KeystoreFailure.SignatureNotValid,
                )
            }
        }

    private suspend fun <T : Any> combinedFile(
        path: String,
        name: String,
        alias: String,
        password: String,
        filePath: String,
        action: CryptAction,
        published: (T, File) -> T,
        block: (Key, PrivateKey, ByteArray, File) -> Outcome<T>,
    ): Outcome<T> = withFileOutput { report ->
        val signing = action == CryptAction.ENCRYPT_AND_SIGN
        signatureOperation(path, name, signing, isFile = true) { session ->
            val cached = session.getKey(alias)
                ?: return@signatureOperation Outcome.Error("Could not find the key.", KeystoreFailure.KeyNotFound)
            val privateKey = when (val result = rsaPrivateKey(session.cache, alias, password, action)) {
                is Outcome.Error -> return@signatureOperation result
                is Outcome.Success -> result.value
            }
            val publicKey = cached.publicKey
                ?: return@signatureOperation Outcome.Error("Could not find the public key.", KeystoreFailure.KeyNotFound)
            // Staging checks the path too late to prevent a blocking read from a pipe or device.
            val input = catchingCancellable {
                val source = File(filePath)
                if (source.isFile) source.readBytes() else null
            }.getOrNull() ?: return@signatureOperation Outcome.Error(
                "Could not read the selected file.", KeystoreFailure.FileUnavailable,
            )
            val run = currentCoroutineContext()
            catchingCancellable {
                withStagedOutputFile(
                    filePath,
                    File(platform.cryptOutputPath(filePath)),
                    if (signing) "encrypted" else "decrypted",
                    isCurrent = { run.isActive },
                    published = { result, file -> published(result, file).also { report(file) } },
                ) { staging -> block(publicKey, privateKey, input, staging) }
            }.getOrElse { failure ->
                if (failure !is IOException && failure !is SecurityException) throw failure
                Outcome.Error(
                    "Could not write the output file.",
                    if (signing) KeystoreFailure.EncryptFailure else KeystoreFailure.DecryptFailure,
                )
            }
        }
    }

    override suspend fun getPublicKeyBytes(): ByteArray =
        withContext(coroutinesContextFacade.io) {
            passmanSessionScope(userPreferences.getSessionId()) { scope ->
                val publicKey: Key = scope.get(named("encryptionKey"))
                publicKey.encoded
            }
        }

    override suspend fun transferKeystores(device: TrustedDevice): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        runCatching {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            val keysDir = File("$keystoreDir${user.userName}")
            if (!keysDir.isDirectory || keysDir.listFiles()?.isEmpty() != false) {
                return@withContext Outcome.Error("no keystores to transfer", KeystoreFailure.GetAliasesFailure)
            }
            // Never ship the user's primary login keystore - it carries the RSA keypair the
            // device's password DB is encrypted with. Replacing it on the peer would corrupt
            // the peer's existing data.
            val excluded = DirectoryBundler.syncExclusions(user.userName)
            val bundleBytes = DirectoryBundler.bundle(keysDir, excludeBaseNames = excluded)
            val fileName = "${user.userName.hashCode()}_keystore"
            keystoreTransferService.transferKeystoreBundle(bundleBytes, fileName, device)
        }.getOrElse {
            KLogger.e(it) { "failed to transfer keystores" }
            Outcome.Error("failed to transfer keystores: ${it.message}", TransferFailure.GeneralTransferFailure)
        }
    }

    override suspend fun pushKeystores(device: TrustedDevice): Outcome<Unit> = transferKeystores(device)

    override suspend fun pullKeystores(device: TrustedDevice): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        when (val pullOutcome = keystoreTransferService.pullKeystoreBundle(device = device)) {
            is Outcome.Error -> pullOutcome
            is Outcome.Success -> {
                // The transfer service already decrypted the (post-quantum) response.
                val bundle = pullOutcome.value
                if (bundle.isEmpty()) {
                    closeIfFileChanged()
                    return@withContext Outcome.Success(Unit)
                }
                val unbundleResult = runCatching {
                    val user = userPreferences.getUser() as AppUser.LoggedIn
                    val destDir = File("$keystoreDir${user.userName}")
                    // Belt-and-suspenders: even if peer sent the primary login
                    // keystore, do not overwrite our own.
                    val excluded = DirectoryBundler.syncExclusions(user.userName)
                    DirectoryBundler.unbundle(bundle, destDir, excludeBaseNames = excluded)
                }.onFailure {
                    if (it is CancellationException) throw it
                    KLogger.e(it) { "keystore sync pull unbundle failed" }
                }
                // A bundle that failed part-way may already have replaced this file.
                closeIfFileChanged()
                if (unbundleResult.isFailure) {
                    Outcome.Error("failed to apply keystore sync pull", KeystoreFailure.GetAliasesFailure)
                } else {
                    Outcome.Success(Unit)
                }
            }
        }
    }

    /**
     * Listing keystores must not lock the one another screen has open, but a file that was replaced or
     * deleted may no longer hold the keys this session still offers.
     *
     * Returns the loaded store only when it is the [requested] one, if given, and its file is unchanged.
     */
    private fun closeIfFileChanged(requested: File? = null): KeystoreSession? {
        synchronized(sessionLock) {
            val session = activeSession ?: return null
            if (requested != null && canonicalOf(requested) != canonicalOf(session.file)) return null

            // Unreadable attributes prevent using the key but do not prove the store changed.
            val current = stamp(session.file).getOrElse {
                if (it !is NoSuchFileException) return null
                null
            }
            if (current == session.stamp) return session
            replaceSession(null)
            return null
        }
    }

    private fun replaceSession(next: KeystoreSession?) {
        activeSession?.close()
        activeSession = next
    }

    override fun clearKeyStore() {
        synchronized(sessionLock) {
            unlockSessionId = null
            clears++
            lastSettled = lastIssued
            replaceSession(null)
        }
    }
}
