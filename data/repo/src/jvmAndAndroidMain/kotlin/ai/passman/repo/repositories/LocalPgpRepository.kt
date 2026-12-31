package ai.passman.repo.repositories

import ai.passman.cache.di.passmanSessionScope
import ai.passman.crypto.Crypto
import ai.passman.crypto.CryptoKey
import ai.passman.crypto.io.ArtifactDirectoryLock
import ai.passman.crypto.io.DurableFiles
import ai.passman.crypto.io.DurableWriter
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.keys.model.ECDSA
import ai.passman.keys.model.ED25519
import ai.passman.keys.model.ED448
import ai.passman.keys.model.EDDSA
import ai.passman.keys.model.RSA
import ai.passman.pgp.bundled.BundledDeveloperKey
import ai.passman.pgp.service.PgpClient
import ai.passman.pgp.utils.PgpEncryptionKeys
import ai.passman.pgp.utils.PgpGenerationException
import ai.passman.pgp.utils.PgpKeyRingSupport
import ai.passman.pgp.utils.PgpKeys
import ai.passman.pgp.utils.SecretRingExport
import ai.passman.pgp.utils.inspectKeyFileForDeletion
import ai.passman.pgp.utils.inspectKeyFileForExport
import ai.passman.pgp.utils.inspectKeyRingSupport
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.platform.transfer.PgpTransferService
import ai.passman.repo.Platform
import ai.passman.repo.SecretKeyExports
import ai.passman.repo.withStagedOutputFile
import ai.passman.repo.datamapper.toPgpKey
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY_HANDLE
import ai.passman.repo.di.PUBLIC_ENCRYPTION_KEY_HANDLE
import ai.passman.logging.KLogger
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.pgp.UNLOCK_FAILED_MESSAGE
import ai.passman.pgp.toPgpOutcome
import ai.passman.domain.base.model.isSuccessful
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.*
import ai.passman.domain.pgp.repository.PgpPreferences
import ai.passman.domain.pgp.repository.PgpRepository
import ai.passman.domain.settings.exception.TransferFailure
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.repository.UserPreferences
import org.koin.core.qualifier.named
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStream
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.BCPGInputStream
import org.bouncycastle.bcpg.BCPGOutputStream
import org.bouncycastle.bcpg.ContainedPacket
import org.bouncycastle.bcpg.PacketFormat
import org.bouncycastle.bcpg.PacketTags
import org.bouncycastle.bcpg.SecretKeyPacket
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.*
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.bouncycastle.util.io.Streams

private const val MAX_PUBLIC_KEY_FILE_BYTES = 8 * 1024 * 1024
private const val PUBLIC_EXPORT_LIFETIME_MS = 24L * 60 * 60 * 1000
private const val SECRET_RING_SUFFIX = "_secret_ring.asc"
private const val PUBLIC_RING_SUFFIX = "_public_ring.asc"

private fun PGPSecretKeyRing.nonEmptyFingerprints() = secretKeys.asSequence()
    .filterNot { it.isPrivateKeyEmpty }
    .map { it.fingerprint.toHexString() }
    .toSet()

internal class LocalPgpRepository(
    private val platform: Platform,
    private val coroutinesContextFacade: CoroutinesContextFacade,
    private val pgpClient: PgpClient,
    private val userPreferences: UserPreferences,
    private val pgpTransferService: PgpTransferService,
    private val pgpPreferences: PgpPreferences,
    /**
     * Injectable only so a test can make a ring write fail part-way. Production always uses
     * [DurableFiles]. `PgpClient` has its own. This one covers direct writes such as key
     * generation and public-key export.
     */
    private val durable: DurableWriter = DurableFiles,
    private val deleteFile: (File) -> Unit = { Files.delete(it.toPath()) },
) : PgpRepository {
    private val pgpDir = "${platform.getLocalPath()}${File.separator}pgp${File.separator}"

    /**
     * Run [block] against a staging file and publish its output only if this coroutine is still
     * active once the synchronous PGP work has finished. A run the screen cancelled or replaced
     * meanwhile leaves nothing behind. [published] names the published file in the result.
     */
    private suspend fun <T : Any> outputFor(
        sourcePath: String,
        appendName: String,
        published: (T, File) -> T,
        block: (File) -> Outcome<T>,
    ): Outcome<T> {
        val run = currentCoroutineContext()
        return withStagedOutputFile(
            sourcePath,
            File(platform.cryptOutputPath(sourcePath)),
            appendName,
            isCurrent = { run.isActive },
            published = published,
            block = block,
        )
    }

    private val publishedPath: (String, File) -> String = { _, file -> file.absolutePath }

    private val publishedDecryption: (PgpDecryption, File) -> PgpDecryption = { result, file ->
        result.copy(output = file.absolutePath)
    }

    /**
     * Run [block] holding `pgp/<userName>/`'s artifact-directory lock.
     *
     * This is the directory a PGP sync unbundles into, and `unbundle` displaces the file it is about
     * to replace by renaming it away and then renaming the inbound version in. Without this, a key
     * edit landing between those two steps was overwritten having never been preserved.
     *
     * It is taken **here** rather than inside [PgpClient] deliberately. `PgpClient` is handed file
     * paths and knows nothing about artifact directories, so locking there would mean deriving the
     * directory from a ring file's own parent — the same mistake `DirectoryBundler` documents for the
     * conflict store, where a nested entry yields a child of the bundled tree instead of the tree
     * itself. This class owns `pgpDir`, so it can name the directory the lock is actually keyed on.
     *
     * The consequence is that a future direct `PgpClient` write from somewhere else would miss the
     * lock. Every mutating `PgpClient` method is called from this class and nowhere else today, but
     * nothing enforces that — `LocalPgpRepositoryTest` pins that each call site here takes the lock,
     * which is not the same guarantee. A new caller of `PgpClient` has to take it too.
     *
     * Read-modify-write callers hold it across the **read** as well: rewriting a ring means parsing
     * the live file and encoding a new one over it, which is only correct if nothing replaces the
     * file in between.
     */
    private fun <T> inKeyDirectory(userName: String, block: () -> T): T =
        ArtifactDirectoryLock.withLock(File("$pgpDir$userName"), block)

    /**
     * What the bundled-developer-key write decided, carried out of the lock so the suspending
     * preference write can happen after it is released.
     */
    private enum class DeveloperKeyOutcome { OCCUPIED, ALREADY_PRESENT, WRITTEN }

    override suspend fun getKeys(): List<PgpKeyPair> = withContext(coroutinesContextFacade.io) {
        val user = userPreferences.getUser() as AppUser.LoggedIn

        val publicKeys = mutableMapOf<String, RingEntry>()
        val secretKeys = mutableMapOf<String, PgpKey>()
        val pairedKeys = mutableListOf<PgpKeyPair>()

        readKeyEntries(user.userName).forEach { entry ->
            val key = entry.key
            if (key.type == PgpKeyType.Secret) {
                secretKeys[key.fingerprint] = key
            } else {
                val existing = publicKeys[key.fingerprint]
                // A public entry whose file actually contained a PGPPublicKeyRing must never be
                // displaced by the public half synthesized from a secret ring. Within the
                // same provenance the first file in name order wins, even if too large to export.
                if (existing == null || (entry.fromPublicRing && !existing.fromPublicRing)) {
                    publicKeys[key.fingerprint] = entry
                }
            }
        }

        val certificates = accountCertificates(user.userName)
        publicKeys.forEach { (_, entry) ->
            val publicKey = entry.key
            secretKeys[publicKey.fingerprint]?.let { secretKey ->
                val canSign = catchingCancellable {
                    PgpKeys.readSecretKey(PgpKeyRef(secretKey.path, publicKey.fingerprint), certificates)
                }.isSuccess
                pairedKeys.add(PgpKeyPair(publicKey, secretKey, canSign = canSign, hasPublicKeyFile = entry.fromPublicRing))
            } ?: pairedKeys.add(PgpKeyPair(publicKey = publicKey, secretKey = null))
        }

        pairedKeys
    }

    private fun List<RingEntry>.ambiguousId(keyId: Long): Boolean =
        asSequence().map { it.key }.filter { it.keyId == keyId }.map { it.fingerprint }.distinct().take(2).count() > 1

    /** A candidate path can still contain an unlisted second armor block. Never share it directly. */
    internal suspend fun getPublicKeyPath(keyId: Long): Outcome<String> =
        withPublicKeyCandidate(keyId) { key, _ -> key.path }

    override suspend fun exportPublicKey(keyId: Long): Outcome<String> = withPublicKeyCandidate(keyId) { key, bytes ->
        val ring = PGPUtil.getDecoderStream(bytes.inputStream()).use { input ->
            val factory = PGPObjectFactory(input, JcaKeyFingerprintCalculator())
            generateSequence { factory.nextObject() }.filterIsInstance<PGPPublicKeyRing>().first {
                it.publicKey.fingerprint.joinToString("") { byte -> String.format("%02X", byte) } == key.fingerprint
            }
        }
        val packets = publicTransferPackets(ring)
        val target = newPublicExport(key.fileName)
        durable.write(target) { out ->
            if (bytes.first() >= 0) {
                ArmoredOutputStream(out).use { it.write(packets) }
            } else {
                out.write(packets)
            }
        }
        target.absolutePath
    }

    private fun publicTransferPackets(ring: PGPPublicKeyRing): ByteArray {
        // BC 1.87 keeps trust packets after primary-key signatures even with forTransfer=true.
        // Filter the entire transfer stream before adding fresh armor.
        val transfer = ring.getEncoded(true)
        val result = ByteArrayOutputStream(transfer.size)
        BCPGInputStream(transfer.inputStream()).use { input ->
            BCPGOutputStream(result, PacketFormat.ROUNDTRIP).use { output ->
                while (true) {
                    val packet = input.readPacket() ?: break
                    if (packet.packetTag == PacketTags.TRUST) continue
                    check(packet is ContainedPacket)
                    output.writePacket(packet)
                }
            }
        }
        return result.toByteArray()
    }

    private fun newPublicExport(fileName: String): File {
        // Desktop's normal crypt output goes beside its source, which here would be synced.
        val local = Paths.get(platform.getLocalPath()).toRealPath()
        val crypt = local.resolve(Platform.CRYPT_OUTPUT_DIR)
        val root = crypt.resolve("public-keys")
        check(!Files.isSymbolicLink(crypt) && !Files.isSymbolicLink(root))
        Files.createDirectories(root)
        check(root.toRealPath() == root)
        sweepPublicExports(root)

        // A recipient or pending confirmation may still hold the previous path, even for
        // another certificate from the same source file.
        return Files.createTempDirectory(root, "export-").resolve(fileName).toFile()
    }

    @OptIn(ExperimentalPathApi::class)
    private fun sweepPublicExports(root: Path) {
        val cutoff = System.currentTimeMillis() - PUBLIC_EXPORT_LIFETIME_MS
        catchingCancellable {
            Files.newDirectoryStream(root).use { entries ->
                for (entry in entries) {
                    catchingCancellable {
                        // Path deletion does not follow symbolic links within an expired directory.
                        if (Files.isDirectory(entry, NOFOLLOW_LINKS) &&
                            Files.getLastModifiedTime(entry, NOFOLLOW_LINKS).toMillis() < cutoff
                        ) {
                            entry.deleteRecursively()
                        }
                    }
                }
            }
        }
    }

    private suspend fun withPublicKeyCandidate(
        keyId: Long,
        useCandidate: (PgpKey, ByteArray) -> String,
    ): Outcome<String> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            var candidate: Pair<PgpKey, ByteArray>? = null
            var oversizedMatch = false
            // Keep the first eligible file's bytes. A sync can replace its path while we finish
            // checking the rest of the listing for ID collisions.
            val entries = readKeyEntries(user.userName) { file ->
                file.inputStream().use { source ->
                    // Files too large to export still participate in the ordinary streaming
                    // listing. Ignoring them could hide an ID collision or change file order.
                    val bytes = if (candidate == null && source.channel.size() <= MAX_PUBLIC_KEY_FILE_BYTES) {
                        Streams.readAllLimited(source, MAX_PUBLIC_KEY_FILE_BYTES)
                    } else null
                    val listed = processKeyRing(file.absolutePath, file.name, bytes?.inputStream() ?: source)
                    if (candidate == null && listed.none { it.key.type == PgpKeyType.Secret }) {
                        listed.firstOrNull { it.fromPublicRing && it.key.keyId == keyId }?.let {
                            if (bytes == null) {
                                oversizedMatch = true
                            } else {
                                candidate = it.key to bytes
                            }
                        }
                    }
                    listed
                }
            }
            if (entries.ambiguousId(keyId)) {
                return@withContext Outcome.Error("Multiple keys share this ID", PgpFailure.SharePublicKeyFailure)
            }
            val (key, bytes) = candidate ?: return@withContext Outcome.Error(
                if (oversizedMatch) "failed to export public key" else "no public key ring file for key",
                PgpFailure.SharePublicKeyFailure,
            )
            // BC can silently drop an unknown subkey and every subkey after it.
            when (val support = inspectKeyRingSupport(bytes)) {
                is PgpKeyRingSupport.UnsupportedAlgorithm -> Outcome.Error(
                    "this key uses algorithm ${support.algorithmId}, which this version cannot read",
                    PgpFailure.UnsupportedKeyAlgorithm(support.algorithmId),
                )
                PgpKeyRingSupport.NotAKeyRing -> Outcome.Error("failed to export public key", PgpFailure.SharePublicKeyFailure)
                PgpKeyRingSupport.Supported -> Outcome.Success(useCandidate(key, bytes))
            }
        }.getOrElse {
            KLogger.e(it) { "failed to export public key" }
            Outcome.Error("failed to export public key", PgpFailure.SharePublicKeyFailure)
        }
    }

    private val secretExports = SecretKeyExports(platform)

    override fun discardPrivateKeyExport(path: String) = secretExports.discard(path)

    override suspend fun getSecretKeyPath(keyId: Long, passphrase: String): Outcome<PgpPrivateKeyExport> {
        // Cancellation can discard the result on the way back from the IO dispatcher.
        var published: String? = null
        try {
            return withContext(coroutinesContextFacade.io) {
                catchingCancellable {
                    val user = userPreferences.getUser() as AppUser.LoggedIn
                    inKeyDirectory(user.userName) {
                        secretExports.clear()
                        secretKeyForExport(user.userName, keyId, passphrase).also {
                            if (it is Outcome.Success) published = it.value.path
                        }
                    }
                }.getOrElse {
                    KLogger.e(it) { "failed to export secret key" }
                    Outcome.Error("failed to export secret key", PgpFailure.ExportPrivateKeyFailure)
                }
            }
        } catch (error: Throwable) {
            published?.let(secretExports::discard)
            throw error
        }
    }

    private class SecretCopy(val file: File, val candidate: SecretRingExport) {
        val fingerprints = candidate.ring.nonEmptyFingerprints()

        fun isProtected(): Boolean = candidate.ring.secretKeys.asSequence()
            .filterNot { it.isPrivateKeyEmpty }
            .all { key ->
                key.s2KUsage != SecretKeyPacket.USAGE_NONE && key.keyEncryptionAlgorithm != SymmetricKeyAlgorithmTags.NULL
            }
    }

    private fun File.keyBytes() = catchingCancellable { readBytes() }.getOrNull()
        ?.takeUnless { it.isEmpty() && name.endsWith(SECRET_RING_SUFFIX) }

    private fun keyInventory(bytes: ByteArray?, keyId: Long? = null) =
        bytes?.let { catchingCancellable { inspectKeyFileForExport(it, keyId) }.getOrNull() }

    private fun secretKeyForExport(userName: String, keyId: Long, passphrase: String): Outcome<PgpPrivateKeyExport> {
        val primaries = mutableSetOf<String>()
        val copies = mutableListOf<SecretCopy>()
        val unreadable = mutableListOf<String>()
        var refusal: Outcome.Error? = null
        for (file in keyFiles(userName)) {
            val inventory = keyInventory(file.keyBytes(), keyId)
            if (inventory == null) {
                unreadable += file.name
                continue
            }
            val matching = inventory.primaries.filter { it.keyId == keyId }
            matching.mapTo(primaries) { it.fingerprint }
            if (primaries.size > 1 && refusal == null) {
                refusal = Outcome.Error(
                    "Multiple keys share this ID, including a key in ${file.name}.", PgpFailure.ExportPrivateKeyFailure,
                )
            }
            val algorithm = inventory.unsupportedAlgorithm
            if (algorithm != null) {
                refusal = refusal ?: Outcome.Error(
                    "${file.name} uses algorithm $algorithm, which this version cannot read.",
                    PgpFailure.UnsupportedKeyAlgorithm(algorithm),
                )
                continue
            }
            val missing = matching.count { it.secret } > inventory.secrets.count { it.packets != null }
            if (inventory.unidentifiedSecret || missing) unreadable += file.name
            inventory.secrets.mapTo(copies) { SecretCopy(file, it) }
        }
        fun Outcome.Error.withWarnings(): Outcome.Error {
            if (unreadable.isEmpty()) return this
            return copy(message = "${message.removeSuffix(".")}. Could not fully check ${unreadable.joinToString()}.")
        }

        if (refusal != null) return refusal.withWarnings()
        if (copies.isEmpty()) {
            val message = if (unreadable.isEmpty()) "no secret key ring file for key"
            else "Could not read the secret key packets in ${unreadable.joinToString()}."
            return Outcome.Error(message, PgpFailure.ExportPrivateKeyFailure)
        }

        val required = copies.flatMapTo(mutableSetOf<String>()) { it.fingerprints }
        val complete = copies.filter { it.candidate.packets != null && it.fingerprints == required }
        if (complete.isEmpty()) {
            val names = (copies.map { it.file.name } + unreadable).distinct().joinToString()
            val message = "No complete secret ring can be exported. Check $names."
            return Outcome.Error(message, PgpFailure.ExportPrivateKeyFailure)
        }
        val selected = complete.firstOrNull { it.isProtected() }
        if (selected == null) {
            val names = complete.map { it.file.name }.distinct().joinToString()
            return Outcome.Error(
                "A secret key in $names is not passphrase-protected.", PgpFailure.ExportPrivateKeyFailure,
            ).withWarnings()
        }
        val failure = verifyPassphraseUnlocks(selected, keyId, passphrase)
        if (failure != null) return failure.withWarnings()
        val exportName = "private-key-%016X.asc".format(keyId)
        val exported = secretExports.write(exportName, checkNotNull(selected.candidate.packets), durable)
        for (name in unreadable) KLogger.w { "Could not fully check $name" }
        return Outcome.Success(PgpPrivateKeyExport(exported.absolutePath, unreadable))
    }

    private fun verifyPassphraseUnlocks(copy: SecretCopy, keyId: Long, passphrase: String): Outcome.Error? {
        val file = copy.file
        val secretKey = copy.candidate.ring.secretKey

        // Bouncy Castle returns null for a GNU dummy primary even with the right passphrase.
        val privateKey = try {
            secretKey.extractPrivateKey(
                BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(passphrase.toCharArray())
            )
        } catch (e: PGPException) {
            // Checksum mismatch, AEAD tag failure, ... — whatever the protection mode, a
            // PGPException out of the extract means the passphrase did not unlock the key.
            KLogger.e(e) { "private key export refused: unlock failed for ${file.name}" }
            return Outcome.Error(UNLOCK_FAILED_MESSAGE, PgpFailure.WrongPassword)
        }
        if (privateKey == null || privateKey.keyID != keyId) {
            KLogger.e { "getSecretKeyPath: ${file.name} extracted no usable private key (dummy stub?)" }
            return Outcome.Error("secret key could not be verified", PgpFailure.ExportPrivateKeyFailure)
        }
        return null
    }

    /**
     * The account's top-level key files, in name order, temp staging files excluded. Writers stage
     * `<name>.<random>.tmp` beside their target before the atomic replace (this repository's
     * developer-key import included), and a crashed writer leaves that debris behind; listing
     * it would be worse than noise — the first-in-name-order dedup could hand out a path that
     * is about to vanish.
     */
    private fun listKeyFiles(userName: String): List<File>? =
        File("$pgpDir$userName")
            .listFiles { file ->
                file.isFile && !file.name.endsWith(DirectoryBundler.TEMP_FILE_SUFFIX)
            }
            ?.sortedBy { it.name }

    private fun keyFiles(userName: String): List<File> = listKeyFiles(userName).orEmpty()

    /**
     * Top-level key entries in the user's key directory, in file-name order so callers that dedup by
     * keyId are deterministic — File.listFiles() order is unspecified. The sort is load-bearing:
     * LocalPgpRepositoryTest's dedup tests rely on it, and without it they degrade to
     * order-dependent flakes. A file that fails to parse is logged and skipped instead of
     * failing the whole listing.
     */
    private fun readKeyEntries(
        userName: String,
        read: (File) -> List<RingEntry> = { processKeyRing(it.absolutePath, it.name) },
    ): List<RingEntry> = keyFiles(userName).flatMap { file ->
        catchingCancellable { read(file) }.getOrElse {
            KLogger.e(it) { "skipping unparseable pgp key file: ${file.name}" }
            emptyList()
        }
    }

    override suspend fun getKey(keyId: Long): PgpKeyPair? = withContext(coroutinesContextFacade.io) {
        getKeys().singleOrNull { key -> key.publicKey.keyId == keyId }
    }

    override suspend fun getPreferredSigningKeyFingerprint(): String? = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            pgpPreferences.getPreferredSigningKeyFingerprint(user.userName)
        }.getOrElse {
            KLogger.w { "Failed to read the preferred signing key" }
            null
        }
    }

    override suspend fun setPreferredSigningKeyFingerprint(fingerprint: String) {
        withContext(coroutinesContextFacade.io) {
            // A preference write must not turn a completed encryption into a failure.
            catchingCancellable {
                val user = userPreferences.getUser() as AppUser.LoggedIn
                pgpPreferences.setPreferredSigningKeyFingerprint(user.userName, fingerprint)
            }.onFailure {
                KLogger.w { "Failed to remember the preferred signing key" }
            }
        }
    }

    override suspend fun createPgpKey(
        name: String,
        email: String,
        password: String,
        algorithm: PgpKeyAlgorithm,
        length: Int,
        expiration: Long
    ): Outcome<String> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            // Sync and other creators must see the pair as occupied from allocation through publication.
            inKeyDirectory(user.userName) {
                val directory = File("$pgpDir${user.userName}")
                val base = allocateKeyBase(directory, name)
                val algo = when (algorithm) {
                    PgpKeyAlgorithm.RSA_SIGN, PgpKeyAlgorithm.RSA_ENCRYPT -> RSA
                    PgpKeyAlgorithm.ED25519 -> EDDSA
                    PgpKeyAlgorithm.ECDSA_ECDH -> ECDSA
                    PgpKeyAlgorithm.ED25519_X25519 -> ED25519
                    PgpKeyAlgorithm.ED448_X448 -> ED448
                }
                val generator = PgpKeys.createPgpKeyRingGenerator(
                    userId = UserId(name = name, email = email, isRevoked = false).toString(),
                    algorithm = algo,
                    length = length,
                    expirationInSeconds = expiration,
                    password = password,
                )
                val secretRing = generator.generateSecretKeyRing()
                val publicRing = generator.generatePublicKeyRing()

                // Publish the secret first so a failed second write leaves a recoverable key.
                PgpKeys.saveSecretKeyRingToFile(secretRing, File(directory, base + SECRET_RING_SUFFIX).absolutePath, durable)
                catchingCancellable {
                    PgpKeys.savePublicKeyRingToFile(publicRing, File(directory, base + PUBLIC_RING_SUFFIX).absolutePath, durable)
                }.getOrElse {
                    KLogger.e(it) { "failed to publish the public key file" }
                    return@inKeyDirectory Outcome.Error(
                        "The key was created, but its public key file could not be written. Open the key to create it.",
                        PgpFailure.PublicKeyFileNotWritten,
                    )
                }
                Outcome.Success(base)
            }
        }.getOrElse {
            KLogger.e(it) { "failed to create new key" }
            val message = (it as? PgpGenerationException)?.message ?: "failed to create new key"
            Outcome.Error(message, PgpFailure.GeneralPgpError(message))
        }
    }

    private fun allocateKeyBase(directory: File, name: String): String {
        val base = pgpStorageBaseName(name)
        for (number in 1..Int.MAX_VALUE) {
            val candidate = if (number == 1) base else "$base-$number"
            val secretFree = isKeyPathFree(File(directory, candidate + SECRET_RING_SUFFIX).toPath())
            val publicFree = isKeyPathFree(File(directory, candidate + PUBLIC_RING_SUFFIX).toPath())
            if (secretFree && publicFree) return candidate
        }
        error("No available key file name")
    }

    private fun isKeyPathFree(path: Path): Boolean = when {
        Files.notExists(path, NOFOLLOW_LINKS) -> true
        Files.exists(path, NOFOLLOW_LINKS) -> false
        else -> throw IOException("Could not determine whether the key file exists: $path")
    }

    override suspend fun createPublicKeyFile(keyId: Long): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        fun refused(message: String) = Outcome.Error(message, PgpFailure.GeneralPgpError(message))

        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            inKeyDirectory(user.userName) {
                val entries = readKeyEntries(user.userName)
                if (entries.ambiguousId(keyId)) return@inKeyDirectory refused("Multiple keys share this ID")
                val secret = entries.lastOrNull { it.key.keyId == keyId && it.key.type == PgpKeyType.Secret }?.key
                    ?: return@inKeyDirectory refused("No secret key file was found for this key.")
                if (entries.any { it.fromPublicRing && it.key.fingerprint == secret.fingerprint }) {
                    return@inKeyDirectory refused("This key already has a public key file.")
                }
                when (val support = supportOf(secret.path)) {
                    is PgpKeyRingSupport.UnsupportedAlgorithm -> return@inKeyDirectory Outcome.Error(
                        "This key uses algorithm ${support.algorithmId}, which this version cannot read.",
                        PgpFailure.UnsupportedKeyAlgorithm(support.algorithmId),
                    )
                    PgpKeyRingSupport.NotAKeyRing -> return@inKeyDirectory refused("Could not read the secret key file.")
                    PgpKeyRingSupport.Supported -> Unit
                }
                val ring = PgpKeys.loadSecretKeyRing(PgpKeyRef(secret.path, secret.fingerprint))
                val target = publicKeyTarget(File(secret.path))
                PgpKeys.savePublicKeyRingToFile(ring.toCertificate(), target.absolutePath, durable)
                Outcome.Success(Unit)
            }
        }.getOrElse {
            KLogger.e(it) { "failed to create public key file" }
            refused("The public key file could not be written.")
        }
    }

    private fun publicKeyTarget(secret: File): File {
        val directory = requireNotNull(secret.parentFile)
        val base = if (secret.name.endsWith(SECRET_RING_SUFFIX)) {
            val existingBase = secret.name.removeSuffix(SECRET_RING_SUFFIX)
            val sibling = File(directory, existingBase + PUBLIC_RING_SUFFIX)
            if (pgpStorageBaseName(existingBase) == existingBase && isKeyPathFree(sibling.toPath())) return sibling
            existingBase
        } else {
            secret.nameWithoutExtension
        }
        return File(directory, allocateKeyBase(directory, base) + PUBLIC_RING_SUFFIX)
    }

    override suspend fun encryptPgpMessage(plainText: String, recipient: PgpKeyRef): Outcome<String> =
        catchingCancellable {
            withEncryptionKeys(recipient) { keys -> pgpClient.encryptPgpMessage(plainText, recipient, keys) }
        }.getOrElse {
            KLogger.e(it) { "failed to encrypt message" }
            Outcome.Error("failed to encrypt message", PgpFailure.EncryptFailure)
        }

    override suspend fun encryptPgpFile(filePath: String, recipient: PgpKeyRef): Outcome<String> =
        catchingCancellable {
            withEncryptionKeys(recipient) { keys ->
                outputFor(filePath, "encrypted", publishedPath) { newFile ->
                    pgpClient.encryptPgpFile(filePath, newFile.absolutePath, recipient, keys)
                }
            }
        }.getOrElse {
            KLogger.e(it) { "failed to encrypt file" }
            Outcome.Error("failed to encrypt file", PgpFailure.EncryptFailure)
        }

    override suspend fun decryptPgpMessage(encryptedText: String, recipient: PgpKeyRef, keyPassword: String): Outcome<PgpDecryption> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                pgpClient.decryptPgpMessage(encryptedText, recipient, keyPassword)
            }.getOrElse {
                KLogger.e(it) { "failed to decrypt message" }
                Outcome.Error("failed to decrypt message", PgpFailure.DecryptFailure)
            }
        }

    override suspend fun decryptPgpFile(
        encryptedFilePath: String,
        recipient: PgpKeyRef,
        keyPassword: String
    ): Outcome<PgpDecryption> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                outputFor(encryptedFilePath, "decrypted", publishedDecryption) { newFile ->
                    pgpClient.decryptPgpFile(encryptedFilePath, newFile.absolutePath, recipient, keyPassword)
                }
            }.getOrElse {
                KLogger.e(it) { "failed to decrypt file" }
                Outcome.Error("decrypt file error", PgpFailure.DecryptFailure)
            }
        }

    override suspend fun clearSign(plainText: String, signer: PgpKeyRef, keyPassword: String): Outcome<String> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                pgpClient.clearSign(plainText, signer, keyPassword, accountCertificates())
            }.getOrElse {
                KLogger.e(it) { "failed to clear sign" }
                Outcome.Error("clear sign failure", PgpFailure.SignFailure)
            }
        }

    override suspend fun clearSignFile(
        plainFilePath: String,
        signer: PgpKeyRef,
        keyPassword: String
    ): Outcome<String> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                val certificates = accountCertificates()
                outputFor(plainFilePath, "signed", publishedPath) { newFile ->
                    pgpClient.clearSignFile(plainFilePath, newFile.absolutePath, signer, keyPassword, certificates)
                }
            }.getOrElse {
                KLogger.e(it) { "failed to clear sign file" }
                Outcome.Error("clear sign failure", PgpFailure.SignFailure)
            }
        }

    override suspend fun sign(
        plainText: String,
        signer: PgpKeyRef,
        passPhrase: String,
        armor: Boolean,
        digestName: String
    ): Outcome<String> = withContext(coroutinesContextFacade.io) {
        pgpClient.sign(plainText, signer, passPhrase, armor, digestName, accountCertificates())
    }

    override suspend fun verifyClearSignature(signedText: String, signer: PgpKeyRef): Outcome<PgpVerifiedText> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                pgpClient.verifyClearSignature(signedText, signer, accountCertificates())
            }.onFailure {
                KLogger.e { "failed to verify clear signature: ${it::class.simpleName}" }
            }.getOrNull() ?: Outcome.Error("failed to verify signature", PgpFailure.SignVerifyFailure)
        }

    override suspend fun verifyClearSignatureFile(signedFilePath: String, signer: PgpKeyRef): Outcome<PgpVerifiedText> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                pgpClient.verifyClearSignatureFile(signedFilePath, signer, accountCertificates())
            }.onFailure {
                KLogger.e { "failed to verify clear signature file: ${it::class.simpleName}" }
            }.getOrNull() ?: Outcome.Error("failed to verify signature", PgpFailure.SignVerifyFailure)
        }

    override suspend fun verifySignature(signatureText: String, publicKeyPath: String): Outcome<Unit> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                pgpClient.verifySignature(signatureText, publicKeyPath)
            }.onFailure {
                KLogger.e(it) { "failed to verify signature, ${it.message}" }
            }.getOrNull() ?: Outcome.Error("failed to verify signature", PgpFailure.SignVerifyFailure)
        }

    override suspend fun signAndEncrypt(
        plainText: String,
        recipient: PgpKeyRef,
        signer: PgpKeyRef,
        keyPassword: String
    ): Outcome<String> = catchingCancellable {
        withEncryptionKeys(recipient, signer) { keys ->
            pgpClient.signAndEncrypt(plainText, recipient, signer, keyPassword, keys)
        }
    }.getOrElse {
        KLogger.e(it) { "failed to sign and encrypt" }
        Outcome.Error("failed to sign and encrypt", PgpFailure.SignAndEncryptFailure)
    }

    override suspend fun signAndEncryptFile(
        plainFilePath: String,
        recipient: PgpKeyRef,
        signer: PgpKeyRef,
        keyPassword: String
    ): Outcome<String> = catchingCancellable {
        withEncryptionKeys(recipient, signer) { keys ->
            outputFor(plainFilePath, "encrypted_signed", publishedPath) { newFile ->
                pgpClient.signAndEncryptFile(
                    plainFilePath = plainFilePath,
                    newFilePath = newFile.absolutePath,
                    recipient = recipient,
                    signer = signer,
                    keyPassword = keyPassword,
                    account = keys,
                )
            }
        }
    }.getOrElse {
        KLogger.e(it) { "failed to sign and encrypt file" }
        Outcome.Error("failed to sign and encrypt", PgpFailure.SignAndEncryptFailure)
    }

    private suspend fun withEncryptionKeys(
        recipient: PgpKeyRef,
        signer: PgpKeyRef? = null,
        encrypt: suspend (PgpEncryptionKeys) -> Outcome<String>,
    ): Outcome<String> {
        val user = userPreferences.getUser() as AppUser.LoggedIn
        val directory = File("$pgpDir${user.userName}")
        fun snapshot() = ArtifactDirectoryLock.withLock(directory) {
            encryptionKeys(user.userName, recipient, signer)
        }
        // A thread that already holds the directory cannot wait for an IO worker to take it.
        val reentrantSnapshot = if (ArtifactDirectoryLock.isHeldByCurrentThread(directory)) snapshot() else null
        return withContext(coroutinesContextFacade.io) { encrypt(reentrantSnapshot ?: snapshot()) }
    }

    private fun encryptionKeys(userName: String, recipient: PgpKeyRef, signer: PgpKeyRef?): PgpEncryptionKeys {
        val publicRings = mutableListOf<PGPPublicKeyRing>()
        val secretCertificates = mutableListOf<PGPPublicKeyRing>()
        var secretFingerprints: Set<String>? = null
        val files = catchingCancellable { listKeyFiles(userName) }.getOrNull()
        var unreadableSecretFile = if (files == null) "the PGP key folder" else null
        for (file in files.orEmpty()) {
            val bytes = file.keyBytes()
            val sources = bytes?.let { catchingCancellable { PgpKeys.readCertificateSources(it) }.getOrNull() }
            val matching = mutableListOf<PGPSecretKeyRing>()
            for (source in sources.orEmpty()) {
                val secret = source.secret
                if (secret == null) {
                    publicRings += source.certificate
                } else {
                    secretCertificates += source.certificate
                    val fingerprint = secret.publicKey.fingerprint.toHexString()
                    if (fingerprint.equals(recipient.primaryFingerprint, ignoreCase = true)) {
                        matching += secret
                    }
                }
            }
            // getKeys keeps the last secret file in name order. Decryption requires a unique ring there.
            if (matching.isNotEmpty()) {
                secretFingerprints = matching.singleOrNull()?.nonEmptyFingerprints().orEmpty()
            } else if (secretFingerprints == null && unreadableSecretFile == null) {
                // The certificate reader stops at the first armor boundary, even on success.
                val inventory = keyInventory(bytes)
                val couldHoldSecret = inventory == null || inventory.unidentifiedSecret || inventory.primaries.any {
                    it.secret && it.fingerprint.equals(recipient.primaryFingerprint, ignoreCase = true)
                }
                if (couldHoldSecret) unreadableSecretFile = file.name
            }
        }
        return PgpEncryptionKeys(
            publicRings, secretCertificates, secretFingerprints, selectedPaths = listOfNotNull(recipient.path, signer?.path),
            unreadableSecretFile = unreadableSecretFile,
        )
    }

    private fun accountCertificates(userName: String): List<PGPPublicKeyRing> =
        keyFiles(userName).flatMap { file ->
            catchingCancellable { PgpKeys.readCertificates(file) }.getOrElse { emptyList() }
        }

    private suspend fun accountCertificates(): List<PGPPublicKeyRing> =
        accountCertificates((userPreferences.getUser() as AppUser.LoggedIn).userName)

    private suspend fun signerKeyPaths(): List<String> {
        val user = userPreferences.getUser() as AppUser.LoggedIn
        return keyFiles(user.userName).map { it.absolutePath }
    }

    override suspend fun verifyAndDecrypt(
        encryptedText: String,
        recipient: PgpKeyRef,
        keyPassword: String,
    ): Outcome<PgpDecryption> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            pgpClient.verifyAndDecrypt(encryptedText, recipient, keyPassword, signerKeyPaths())
        }.getOrElse {
            KLogger.e(it) { "failed to decrypt and verify" }
            Outcome.Error("failed to decrypt and verify", PgpFailure.DecryptAndVerifyFailure)
        }
    }

    override suspend fun verifyAndDecryptFile(
        encryptedFilePath: String,
        recipient: PgpKeyRef,
        keyPassword: String,
    ): Outcome<PgpDecryption> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val paths = signerKeyPaths()
            outputFor(encryptedFilePath, "decrypted_verified", publishedDecryption) { newFile ->
                pgpClient.verifyAndDecryptFile(encryptedFilePath, newFile, recipient, keyPassword, paths)
            }
        }.getOrElse {
            KLogger.e(it) { "failed to decrypt and verify file" }
            Outcome.Error("failed to decrypt and verify", PgpFailure.DecryptAndVerifyFailure)
        }
    }

    override suspend fun modifyUserId(
        keyPair: PgpKeyPair,
        password: String,
        userId: UserId,
        userIdAction: UserIdAction
    ): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            // Parses the live rings and encodes new ones over them - read and write both inside.
            inKeyDirectory(user.userName) {
                pgpClient.modifyUserId(keyPair = keyPair, userId.wireForm(), password, userIdAction)
            }
            Outcome.Success(Unit)
        }.getOrElse {
            KLogger.e(it) { "failed to modify user id" }
            it.toPgpOutcome("failed to modify user id", when (userIdAction) {
                UserIdAction.ADD -> PgpFailure.AddUserIdFailure
                UserIdAction.REMOVE -> PgpFailure.RemoveUserIdFailure
                UserIdAction.REVOKE -> PgpFailure.RevokeUserIdFailure
            })
        }
    }

    override suspend fun addSubKey(
        keyPair: PgpKeyPair,
        password: String,
        algorithm: PgpKeyAlgorithm,
        length: Int,
        expiration: Long
    ): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val flags = when (algorithm) {
                PgpKeyAlgorithm.RSA_SIGN -> KeyFlags.SIGN_DATA
                PgpKeyAlgorithm.RSA_ENCRYPT -> KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE
                PgpKeyAlgorithm.ED25519 -> error("Ed25519 subkeys are not supported")
                PgpKeyAlgorithm.ECDSA_ECDH -> error("ECDSA subkeys are not supported")
                PgpKeyAlgorithm.ED25519_X25519 -> error("Ed25519/X25519 subkeys are not supported")
                PgpKeyAlgorithm.ED448_X448 -> error("Ed448/X448 subkeys are not supported")
            }

            val user = userPreferences.getUser() as AppUser.LoggedIn
            // Parses the live rings and encodes new ones over them - read and write both inside.
            inKeyDirectory(user.userName) {
                pgpClient.addSubKey(
                    keyPair = keyPair,
                    passphrase = password,
                    algorithm = "RSA",
                    length = length,
                    keyFlags = flags,
                    expirationTimeInSeconds = expiration,
                )
            }

            Outcome.Success(Unit)
        }.getOrElse {
            KLogger.e(it) { "failed to add sub key" }
            val message = (it as? PgpGenerationException)?.message ?: "failed to add sub key"
            it.toPgpOutcome(message, PgpFailure.AddSubKeyFailure)
        }
    }

    override suspend fun modifySubKey(
        keyPair: PgpKeyPair,
        password: String,
        subKeyId: String,
        action: SubKeyAction
    ): Outcome<Unit> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                val user = userPreferences.getUser() as AppUser.LoggedIn
                // Parses the live rings and encodes new ones over them - read and write both inside.
                inKeyDirectory(user.userName) {
                    when (action) {
                        SubKeyAction.REMOVE -> pgpClient.removeSubkey(keyPair, password, subKeyId)
                        SubKeyAction.REVOKE -> pgpClient.revokeSubkey(keyPair, password, subKeyId)
                    }
                }

                Outcome.Success(Unit)
            }.getOrElse {
                KLogger.e(it) { "failed to modify subkey" }
                it.toPgpOutcome("failed to modify subkey", when (action) {
                    SubKeyAction.REMOVE -> PgpFailure.RemoveSubKeyFailure
                    SubKeyAction.REVOKE -> PgpFailure.RevokeSubKeyFailure
                })
            }
        }

    override suspend fun changeKeyExpiry(keyPair: PgpKeyPair, password: String, newExpiry: Long) {

    }

    override suspend fun changeSubKeyExpiry(keyPair: PgpKeyPair, password: String, newExpiry: Long) {

    }

    override suspend fun changeKeyPassword(
        keyPair: PgpKeyPair,
        oldPassword: String,
        newPassword: String
    ): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            // Parses the live secret ring under the old passphrase and encodes a new one over it -
            // read and write both inside.
            inKeyDirectory(user.userName) {
                pgpClient.changePassword(keyPair, oldPassword, newPassword)
                secretExports.clear()
            }
            Outcome.Success(Unit)
        }.getOrElse {
            KLogger.e(it) { "failed to change key password" }
            it.toPgpOutcome("failed to change key password", PgpFailure.ChangePasswordFailure)
        }
    }

    override suspend fun importPgpFile(path: String): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            val source = Paths.get(path)
            val destinationPath = "$pgpDir${user.userName}${File.separator}${source.fileName}"
            val destination = Paths.get(destinationPath)

            // Refuse a bad source before spending space on a staged copy.
            importRefusal(source.toFile())?.let { return@catchingCancellable it }

            inKeyDirectory(user.userName) {
                // The per-user dir otherwise only exists once key generation has run; importing
                // into a fresh account must not depend on that.
                destination.parent?.let { Files.createDirectories(it) }
                // Import keeps the SOURCE's filename, so it can land on a ring that is already
                // there — and `REPLACE_EXISTING` destroyed it. Sync stopped being able to lose key
                // material; this was the same loss through a different door, and the invariant is
                // about the artifact, not about which code path reached it. The displaced ring goes
                // where a sync-displaced one goes, and is restorable from the same screen.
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
                    // The source could change during the copy. Check the bytes we would install
                    // before displacing anything, so a refusal leaves the live ring in place.
                    importRefusal(staged)?.let { return@inKeyDirectory it }
                    if (hasContentAfterArmor(staged)) {
                        return@inKeyDirectory Outcome.Error(
                            "that file holds more after its first key block; import each block as its own file",
                            PgpFailure.ImportKeyFailure,
                        )
                    }
                    DirectoryBundler.preserveBeforeOverwriting(
                        File("$pgpDir${user.userName}"),
                        source.fileName.toString(),
                    )
                    DurableFiles.replace(staged, destination.toFile())
                    Outcome.Success(Unit)
                } finally {
                    staged.delete()
                }
            }
        }.onFailure {
            KLogger.e(it) { "failed to copy import file" }
        }.getOrElse {
            Outcome.Error("failed to import file", PgpFailure.ImportKeyFailure)
        }
    }

    private fun importRefusal(file: File): Outcome.Error? =
        when (val support = file.inputStream().use { inspectKeyRingSupport(it) }) {
            PgpKeyRingSupport.NotAKeyRing -> Outcome.Error(
                "that file is not an OpenPGP key ring",
                PgpFailure.ImportKeyFailure,
            )
            is PgpKeyRingSupport.UnsupportedAlgorithm -> Outcome.Error(
                "this key uses algorithm ${support.algorithmId}, which this version cannot read",
                PgpFailure.UnsupportedKeyAlgorithm(support.algorithmId),
            )
            PgpKeyRingSupport.Supported -> null
        }

    private fun hasContentAfterArmor(file: File): Boolean = file.inputStream().buffered().use { input ->
        input.mark(1)
        if (input.read() and 0x80 != 0) return false
        input.reset()
        input.bufferedReader().useLines { lines ->
            // Mirror the decoder's boundaries so nothing the listing cannot see gets installed.
            val block = lines.dropWhile { !it.startsWith('-') }.drop(1).iterator()
            for (line in block) {
                val footer = line.trimStart(' ', '\t', '\u000B', '\u000C')
                if (!footer.startsWith('-')) continue
                val prefix = "-----END PGP "
                if (!footer.startsWith(prefix)) return true
                val closing = footer.indexOf("-----", startIndex = prefix.length)
                if (closing < 0 || footer.substring(prefix.length, closing).isBlank()) return true
                return footer.substring(closing + 5).isNotBlank() || block.asSequence().any { it.isNotBlank() }
            }
            false
        }
    }

    override suspend fun importBundledDeveloperKey(force: Boolean): Outcome<Boolean> =
        importDeveloperKey(force, BundledDeveloperKey.ARMOR, BundledDeveloperKey.FINGERPRINT)

    /**
     * Seam behind [importBundledDeveloperKey]: production only ever passes the bundled constants;
     * the test passes a mismatched pin (and a secret-ring armor) to prove the guard refuses them.
     */
    internal suspend fun importDeveloperKey(
        force: Boolean,
        armor: String,
        pinnedFingerprint: String,
    ): Outcome<Boolean> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            if (!force && pgpPreferences.isDeveloperKeyImported(user.userName)) {
                // The once-per-account import already ran. Deliberately NOT "file exists":
                // a user who deleted the key keeps it deleted until the explicit re-import.
                return@withContext Outcome.Success(false)
            }

            // Tamper guard: the armor must still parse to exactly one public key ring whose
            // primary fingerprint is the pinned one. Anything else — parse failure, secret-key
            // packets, extra rings, another key — is refused before a byte hits disk.
            val armorBytes = armor.encodeToByteArray()
            val fingerprint = soleImportablePublicRingFingerprint(armorBytes)
            if (fingerprint != pinnedFingerprint) {
                KLogger.e { "bundled developer key failed fingerprint verification; refusing to install it" }
                return@withContext Outcome.Error(
                    "bundled developer key failed verification",
                    PgpFailure.ImportKeyFailure,
                )
            }

            val destination = File("$pgpDir${user.userName}${File.separator}${BundledDeveloperKey.FILE_NAME}")

            // The occupant guard reads `destination` and then decides whether to write over it, so
            // both halves are inside the lock: a sync landing between them would be overwritten on
            // the strength of a check made against bytes it had already replaced. The decision comes
            // back as a value rather than an early return because the lock takes a plain lambda, and
            // the suspending preference write has to happen outside it — this is a blocking lock and
            // must not be held across a suspension point.
            val outcome = inKeyDirectory(user.userName) {
                // Occupant guard: sync copies whatever a peer had under this name, so the slot may
                // already hold key material. The developer key's own content (a peer's earlier
                // import) is treated as already-imported for auto and refreshable for force; ANY
                // other content — a different key, or something that does not parse — is
                // irreplaceable user data and neither mode may overwrite it.
                if (destination.exists()) {
                    val occupantFingerprint = catchingCancellable {
                        soleImportablePublicRingFingerprint(destination.readBytes())
                    }.getOrElse {
                        null
                    }
                    if (occupantFingerprint != pinnedFingerprint) {
                        KLogger.e { "refusing to overwrite ${destination.name}: it does not hold the developer key" }
                        return@inKeyDirectory DeveloperKeyOutcome.OCCUPIED
                    }
                    // A paired device already installed it; record that and skip the write.
                    if (!force) return@inKeyDirectory DeveloperKeyOutcome.ALREADY_PRESENT
                }

                // Fresh accounts have no per-user dir yet (importPgpFile parity).
                destination.parentFile?.let { Files.createDirectories(it.toPath()) }
                // Write-to-temp + fsync + atomic replace: getKeys/sync must never observe a
                // half-written ring.
                //
                // This used to stage with `writeBytes` and then `DurableFiles.replace`. The rename
                // was atomic, so an ordinary write failure could not truncate the live file — but
                // the staged bytes were never fsynced, so a power cut could land the rename ahead of
                // the data and publish a partial or empty developer key. Same class of bug as the
                // ring writers, one step further along.
                durable.write(destination) { it.write(armorBytes) }
                DeveloperKeyOutcome.WRITTEN
            }

            when (outcome) {
                DeveloperKeyOutcome.OCCUPIED -> return@withContext Outcome.Error(
                    "another key occupies the developer key file; refusing to overwrite it",
                    PgpFailure.ImportKeyFailure,
                )
                // Recorded only after verification AND the write both succeeded.
                DeveloperKeyOutcome.ALREADY_PRESENT -> {
                    pgpPreferences.setDeveloperKeyImported(user.userName)
                    Outcome.Success(false)
                }
                DeveloperKeyOutcome.WRITTEN -> {
                    pgpPreferences.setDeveloperKeyImported(user.userName)
                    Outcome.Success(true)
                }
            }
        }.onFailure {
            KLogger.e(it) { "failed to import bundled developer key" }
        }.getOrElse {
            Outcome.Error("failed to import developer key", PgpFailure.ImportKeyFailure)
        }
    }

    /**
     * The primary-key fingerprint (uppercase hex, the app-wide display format) of [armorBytes],
     * or null unless the blob is EXACTLY one [PGPPublicKeyRing] and nothing else — any
     * secret-key packet or additional ring disqualifies the whole blob.
     */
    private fun soleImportablePublicRingFingerprint(armorBytes: ByteArray): String? {
        // "Exactly one public ring" says nothing about what is inside it, and BouncyCastle reports
        // a ring whose unknown subkeys it dropped as perfectly well-formed. Refuse first.
        if (inspectKeyRingSupport(armorBytes) !is PgpKeyRingSupport.Supported) return null

        // A parse failure anywhere propagates: a blob whose tail cannot be parsed must not be
        // accepted on the strength of a valid-looking prefix (the whole armor is what gets written).
        val objects = ByteArrayInputStream(armorBytes).use { stream ->
            val factory = PGPObjectFactory(PGPUtil.getDecoderStream(stream), JcaKeyFingerprintCalculator())
            generateSequence { factory.nextObject() }.toList()
        }
        val ring = (objects.singleOrNull() as? PGPPublicKeyRing) ?: return null
        return ring.publicKeys.asSequence().firstOrNull { it.isMasterKey }
            ?.fingerprint?.joinToString("") { byte -> String.format("%02X", byte) }
    }

    private fun deleteFailure(message: String) = Outcome.Error(message, PgpFailure.DeleteKeyPairFailure)

    private fun File.deletionName(directory: File) = relativeTo(directory).invariantSeparatorsPath

    // A sibling lock or a device identity can reveal an account missing from the known list.
    private fun hasAccountMarker(parent: File, name: String): Boolean {
        if (parent.resolve("$name.lock").isFile) return true
        if (name.isEmpty() || name == "." || name == "..") return false
        val relative = parent.resolve(name).relativeTo(File(pgpDir))
        val keystore = File(platform.getLocalPath(), "keystore").resolve(relative).toPath()
        // A regular file in the path rules out an identity, but access denial leaves it unknown.
        fun hasIdentityFile(fileName: String): Boolean = try {
            Files.readAttributes(keystore.resolve(fileName), BasicFileAttributes::class.java).isRegularFile
        } catch (_: AccessDeniedException) {
            true
        } catch (_: IOException) {
            false
        }
        return hasIdentityFile(DirectoryBundler.KEYRING_FILE_NAME) ||
            hasIdentityFile(DirectoryBundler.HYBRID_KEY_FILE_NAME) ||
            hasIdentityFile(DirectoryBundler.ML_DSA_KEY_FILE_NAME)
    }

    private fun deletionRefusal(directory: File, targets: List<File>, secrets: List<File>): Outcome.Error? {
        if (targets.none { it.parentFile == directory }) return deleteFailure("key not found")
        if (secrets.isNotEmpty() && secrets.none { it.parentFile == directory }) {
            return deleteFailure("${secrets.first().deletionName(directory)} contains a secret key the app did not list.")
        }
        for (file in targets) {
            var parent = file.parentFile
            while (parent != null && parent != directory) {
                if (Files.isSymbolicLink(parent.toPath())) {
                    return deleteFailure("${file.deletionName(directory)} is inside a linked directory.")
                }
                // a.conflicts can be the account itself or the conflict store for a.
                val name = parent.name
                val suffix = ".conflicts"
                val owner = if (name.endsWith(suffix, ignoreCase = true)) name.dropLast(suffix.length) else name
                if (hasAccountMarker(parent.parentFile, name) ||
                    (owner != name && hasAccountMarker(parent.parentFile, owner))
                ) {
                    return deleteFailure("${file.deletionName(directory)} belongs to another account.")
                }
                parent = parent.parentFile
            }
        }
        return null
    }

    private fun deletionInventory(
        directory: File,
        keyId: Long,
        otherUsernames: List<String>,
        beforeDelete: Boolean,
    ): Outcome<List<File>> {
        val files = catchingCancellable {
            // Exclude only known accounts and conflict stores strictly below this account.
            val current = directory.toPath().toRealPath()
            val excluded = otherUsernames.flatMap { name ->
                val account = File("$pgpDir$name")
                listOf(account, DirectoryBundler.conflictStore(account))
            }.filter { it.isDirectory }
                .map { it.toPath().toRealPath() }
                .filter { it != current && it.startsWith(current) }

            val entries = checkNotNull(directory.listFiles())
            buildList<File> {
                // As in the key list, an unresolved top-level link is skipped.
                for (entry in entries) {
                    when {
                        entry.isFile -> add(entry)
                        entry.isDirectory -> DirectoryBundler.walkFiles(entry) { add(it) }
                    }
                }
            }.filterNot { it.name.endsWith(DirectoryBundler.TEMP_FILE_SUFFIX) }
                .filterNot { file ->
                    if (excluded.isEmpty()) return@filterNot false
                    // A listed file link belongs to the account containing the link.
                    val parent = file.parentFile.toPath().toRealPath()
                    excluded.any { parent.startsWith(it) }
                }.sortedBy { it.path }
        }.getOrElse {
            return deleteFailure("Could not list the key directory.")
        }
        val secrets = mutableListOf<File>()
        val certificates = mutableListOf<File>()
        var fingerprint: String? = null
        for (file in files) {
            val name = file.deletionName(directory)
            val inventory = catchingCancellable { inspectKeyFileForDeletion(file.readBytes()) }.getOrElse {
                return deleteFailure("Could not read key file $name.")
            }
            val primaries = inventory.primaries
            if (primaries.none { it.keyId == keyId }) continue
            if (primaries.any { it.keyId != keyId }) {
                return deleteFailure("$name is shared with other keys.")
            }
            if (inventory.extraContent) {
                return deleteFailure("$name contains extra data after the first key block.")
            }
            if (!inventory.complete) return deleteFailure("Could not read all of key file $name.")
            if (fingerprint == null) fingerprint = primaries.first().fingerprint
            if (primaries.any { it.fingerprint != fingerprint }) {
                return deleteFailure("Multiple keys share this ID, including a key in $name.")
            }
            if (primaries.any { it.secret }) secrets += file else certificates += file
        }
        val targets = secrets + certificates
        if (beforeDelete) deletionRefusal(directory, targets, secrets)?.let { return it }
        // Keep the listed pair available for retry until every nested copy is gone.
        val (visible, nested) = targets.partition { it.parentFile == directory }
        return Outcome.Success(nested + visible)
    }

    override suspend fun deletePgpKey(keyId: Long): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            // Our own conflict store may link back into this account's key directory.
            val otherUsernames = userPreferences.getKnownUsernames().filterNot { it == user.userName }
            inKeyDirectory(user.userName) {
                val directory = File("$pgpDir${user.userName}")
                val inventory = deletionInventory(directory, keyId, otherUsernames, beforeDelete = true)
                if (!inventory.isSuccessful()) return@inKeyDirectory inventory
                val targets = inventory.value
                secretExports.clear()

                var deleted = 0
                for (file in targets) {
                    val failure = catchingCancellable { deleteFile(file) }.exceptionOrNull()
                    if (failure != null) {
                        KLogger.e(failure) { "failed to delete ${file.deletionName(directory)}" }
                        break
                    }
                    deleted++
                }

                val rescan = deletionInventory(directory, keyId, otherUsernames, beforeDelete = false)
                if (rescan.isSuccessful() && rescan.value.isEmpty()) return@inKeyDirectory Outcome.Success(Unit)
                if (deleted == 0) {
                    return@inKeyDirectory deleteFailure("Could not delete ${targets.first().deletionName(directory)}.")
                }
                if (rescan is Outcome.Error && deleted == targets.size) {
                    return@inKeyDirectory Outcome.Error(
                        "The key files were deleted, but the app could not check that none are left. ${rescan.message}",
                        PgpFailure.PartialKeyDeletion,
                    )
                }
                val remaining = if (rescan.isSuccessful()) rescan.value else targets.drop(deleted)
                val message = buildString {
                    append("Part of the key remains on this device")
                    if (remaining.isNotEmpty()) append(" in " + remaining.joinToString { it.deletionName(directory) })
                    append(".")
                    if (rescan is Outcome.Error) append(" ${rescan.message}")
                }
                Outcome.Error(message, PgpFailure.PartialKeyDeletion)
            }
        }.getOrElse {
            KLogger.e(it) { "failed to delete key pair" }
            deleteFailure("Failed to delete the key pair.")
        }
    }

    override suspend fun transferPgpKeys(device: TrustedDevice): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            val keysDir = File("$pgpDir${user.userName}")
            if (!keysDir.isDirectory || keysDir.listFiles()?.isEmpty() != false) {
                return@withContext Outcome.Error("no pgp keys to transfer", PgpFailure.GeneralPgpError("empty"))
            }
            val bundleBytes = DirectoryBundler.bundle(keysDir)
            val fileName = "${user.userName.hashCode()}_pgp"
            pgpTransferService.transferPgpBundle(bundleBytes, fileName, device)
        }.getOrElse {
            KLogger.e(it) { "failed to transfer pgp keys" }
            Outcome.Error("failed to transfer pgp keys: ${it.message}", TransferFailure.GeneralTransferFailure)
        }
    }

    override suspend fun pushPgpKeys(device: TrustedDevice): Outcome<Unit> = transferPgpKeys(device)

    override suspend fun pullPgpKeys(device: TrustedDevice): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        when (val pullOutcome = pgpTransferService.pullPgpBundle(device = device)) {
            is Outcome.Error -> pullOutcome
            is Outcome.Success -> {
                // The transfer service already decrypted the (post-quantum) response.
                val bundle = pullOutcome.value
                if (bundle.isEmpty()) {
                    return@withContext Outcome.Success(Unit)
                }
                val unbundleResult = catchingCancellable {
                    val user = userPreferences.getUser() as AppUser.LoggedIn
                    val destDir = File("$pgpDir${user.userName}")
                    DirectoryBundler.unbundle(bundle, destDir)
                }.onFailure {
                    KLogger.e(it) { "pgp sync pull unbundle failed" }
                }
                if (unbundleResult.isFailure) {
                    Outcome.Error("failed to apply pgp sync pull", PgpFailure.GeneralPgpError("sync pull unbundle failed"))
                } else {
                    Outcome.Success(Unit)
                }
            }
        }
    }

    /**
     * A parsed key entry plus its provenance: [fromPublicRing] is true only when the file held an
     * actual [PGPPublicKeyRing] — false for the public-typed entry synthesized from a secret ring,
     * whose path points at the secret file and must never win the listing over a real public ring.
     */
    private data class RingEntry(val key: PgpKey, val fromPublicRing: Boolean)

    /**
     * Whether every key in the file at [filePath] uses an algorithm this build can read.
     *
     * Read at the point of use rather than cached on [PgpKey]: files arrive by sync as raw bytes
     * without passing through import, so the listing is not a reliable place to have decided this.
     * An unreadable file returns [PgpKeyRingSupport.NotAKeyRing]. Recovery requires a supported ring.
     */
    private fun supportOf(filePath: String): PgpKeyRingSupport =
        catchingCancellable { FileInputStream(filePath).use { inspectKeyRingSupport(it) } }
            .getOrElse { PgpKeyRingSupport.NotAKeyRing }

    private fun processKeyRing(
        filePath: String,
        fileName: String,
        source: InputStream = FileInputStream(filePath),
    ): List<RingEntry> {
        val result = mutableListOf<RingEntry>()
        source.use { fileStream ->
            val keyInputStream = PGPUtil.getDecoderStream(fileStream)
            val pgpFactory = PGPObjectFactory(keyInputStream, JcaKeyFingerprintCalculator())
            while (true) {
                val obj = pgpFactory.nextObject() ?: break

                when (obj) {
                    is PGPPublicKeyRing -> {
                        val keys = obj.publicKeys.asSequence().toList()
                        val primary = keys.firstOrNull { it.isMasterKey }
                        val subKeys = keys.filter { !it.isMasterKey }

                        primary?.let { primaryKey ->
                            val mappedSubKeys = subKeys.map { subKey -> subKey.toPgpKey(filePath, fileName, listOf()) }
                            primaryKey.toPgpKey(filePath, fileName, mappedSubKeys)
                        }?.let {
                            result.add(RingEntry(it, fromPublicRing = true))
                        }
                    }
                    is PGPSecretKeyRing -> {
                        val keys = obj.secretKeys.asSequence().toList()
                        val primary = keys.firstOrNull { it.isMasterKey }
                        val subKeys = keys.filter { !it.isMasterKey }

                        primary?.let { primaryKey ->
                            val mappedSubKeys = subKeys.map { subKey -> subKey.toPgpKey(filePath, fileName, listOf()) }
                            primaryKey.toPgpKey(filePath,fileName, mappedSubKeys).let {
                                result.add(RingEntry(it, fromPublicRing = false))
                            }
                            primaryKey.publicKey.toPgpKey(filePath, fileName, mappedSubKeys).let {
                                result.add(RingEntry(it, fromPublicRing = false))
                            }
                        }
                    }
                    else -> continue
                }
        }
        }

        return result
    }
}
