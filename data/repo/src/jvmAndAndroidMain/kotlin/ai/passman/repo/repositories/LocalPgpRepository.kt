package ai.passman.repo.repositories

import ai.passman.cache.di.passmanSessionScope
import ai.passman.crypto.Crypto
import ai.passman.crypto.CryptoKey
import ai.passman.crypto.io.ArtifactDirectoryLock
import ai.passman.crypto.io.DurableFiles
import ai.passman.crypto.io.DurableWriter
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.keys.model.DSA
import ai.passman.keys.model.ECDSA
import ai.passman.keys.model.ED25519
import ai.passman.keys.model.ED448
import ai.passman.keys.model.EDDSA
import ai.passman.keys.model.ELGAMAL
import ai.passman.keys.model.RSA
import ai.passman.pgp.bundled.BundledDeveloperKey
import ai.passman.pgp.service.PgpClient
import ai.passman.pgp.utils.PgpKeyRingSupport
import ai.passman.pgp.utils.PgpKeys
import ai.passman.pgp.utils.inspectKeyRingSupport
import ai.passman.platform.transfer.DirectoryBundler
import ai.passman.platform.transfer.PgpTransferService
import ai.passman.repo.Platform
import ai.passman.repo.withOutputFile
import ai.passman.repo.datamapper.toPgpKey
import ai.passman.repo.di.PRIVATE_DECRYPTION_KEY_HANDLE
import ai.passman.repo.di.PUBLIC_ENCRYPTION_KEY_HANDLE
import ai.passman.repo.model.AlgorithmDetails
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
import java.io.File
import java.io.FileInputStream
import java.nio.file.Files
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import kotlinx.coroutines.withContext
import org.bouncycastle.bcpg.SecretKeyPacket
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.*
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator

internal class LocalPgpRepository(
    private val platform: Platform,
    private val coroutinesContextFacade: CoroutinesContextFacade,
    private val pgpClient: PgpClient,
    private val userPreferences: UserPreferences,
    private val pgpTransferService: PgpTransferService,
    private val pgpPreferences: PgpPreferences,
    /**
     * Injectable only so a test can make a ring write fail part-way. Production always uses
     * [DurableFiles]. `PgpClient` has its own; this one covers `createKey`, which writes through
     * `PgpKeys` directly and is therefore out of that seam's reach.
     */
    private val durable: DurableWriter = DurableFiles,
) : PgpRepository {
    private val pgpDir = "${platform.getLocalPath()}${File.separator}pgp${File.separator}"

    private fun <T : Any> outputFor(sourcePath: String, appendName: String, block: (File) -> Outcome<T>): Outcome<T> =
        withOutputFile(sourcePath, File(platform.cryptOutputPath(sourcePath)), appendName, block)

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
                // displaced by the public half synthesized from a secret ring: the entry's path
                // is what share flows hand out. Only when no public ring file exists does the
                // synthesized entry (pointing at the secret file) remain the listed one. Within
                // the same provenance the FIRST file in name order wins, matching how
                // getPublicKeyPath picks a file, so details and share agree on the same file.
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
                pairedKeys.add(PgpKeyPair(publicKey, secretKey, canSign = canSign))
            } ?: pairedKeys.add(PgpKeyPair(publicKey = publicKey, secretKey = null))
        }

        pairedKeys
    }

    private fun List<RingEntry>.ambiguousId(keyId: Long): Boolean =
        asSequence().map { it.key }.filter { it.keyId == keyId }.map { it.fingerprint }.distinct().take(2).count() > 1

    override suspend fun getPublicKeyPath(keyId: Long): Outcome<String> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            // Share safety: only a file that parsed as a PGPPublicKeyRing and nothing else may
            // leave the app. The listed pair's publicKey.path can legitimately point at a
            // secret-ring file when no public ring exists (see getKeys), and an imported file
            // can hold a public AND a secret ring concatenated (the GnuPG keyring layout) — the
            // whole file is what gets shared, so any file that also produced a Secret entry is
            // out. If no clean public ring file carries this key, fail rather than fall back.
            val entries = readKeyEntries(user.userName)
            if (entries.ambiguousId(keyId)) {
                return@withContext Outcome.Error("Multiple keys share this ID", PgpFailure.SharePublicKeyFailure)
            }
            val secretPaths = entries.filter { it.key.type == PgpKeyType.Secret }.map { it.key.path }.toSet()
            entries
                .firstOrNull { it.fromPublicRing && it.key.keyId == keyId && it.key.path !in secretPaths }
                ?.let { entry ->
                    // A ring carrying an algorithm this build cannot read is not the ring it
                    // appears to be: BouncyCastle drops an unknown v4 subkey along with every
                    // subkey after it, so what we would hand out is a silently truncated key.
                    when (val support = supportOf(entry.key.path)) {
                        is PgpKeyRingSupport.UnsupportedAlgorithm -> Outcome.Error(
                            "this key uses algorithm ${support.algorithmId}, which this version cannot read",
                            PgpFailure.UnsupportedKeyAlgorithm(support.algorithmId),
                        )

                        else -> Outcome.Success(entry.key.path)
                    }
                }
                ?: Outcome.Error("no public key ring file for key", PgpFailure.SharePublicKeyFailure)
        }.onFailure {
            KLogger.e(it) { "failed to resolve public key path" }
        }.getOrElse {
            Outcome.Error("failed to resolve public key path", PgpFailure.SharePublicKeyFailure)
        }
    }

    override suspend fun getSecretKeyPath(keyId: Long, passphrase: String): Outcome<String> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                val user = userPreferences.getUser() as AppUser.LoggedIn
                if (readKeyEntries(user.userName).ambiguousId(keyId)) {
                    return@withContext Outcome.Error("Multiple keys share this ID", PgpFailure.ExportPrivateKeyFailure)
                }
                val files = keyFiles(user.userName)
                var refusedSharedFile = false
                for (file in files) {
                    val entries = catchingCancellable { processKeyRing(file.absolutePath, file.name) }
                        .getOrElse { emptyList() }
                    if (entries.none { it.key.type == PgpKeyType.Secret && it.key.keyId == keyId }) continue
                    // The whole FILE is what leaves the app. A file that also carries other
                    // keys (imported collection) or a genuine public ring (combined GnuPG
                    // layout) is not this key's standalone secret ring — mirror deletePgpKey
                    // and refuse it rather than leak whatever else it holds.
                    if (entries.any { it.key.keyId != keyId } || entries.any { it.fromPublicRing }) {
                        KLogger.e { "getSecretKeyPath: ${file.name} is not a standalone secret ring for the key; skipping" }
                        refusedSharedFile = true
                        continue
                    }
                    val support = supportOf(file.absolutePath)
                    if (support is PgpKeyRingSupport.UnsupportedAlgorithm) {
                        return@withContext Outcome.Error(
                            "this key uses algorithm ${support.algorithmId}, which this version cannot read",
                            PgpFailure.UnsupportedKeyAlgorithm(support.algorithmId),
                        )
                    }
                    return@withContext verifyPassphraseUnlocks(file, keyId, passphrase)
                }
                if (refusedSharedFile) {
                    Outcome.Error(
                        "the secret ring shares a file with other keys or rings; refusing to export it",
                        PgpFailure.ExportPrivateKeyFailure,
                    )
                } else {
                    Outcome.Error("no secret key ring file for key", PgpFailure.ExportPrivateKeyFailure)
                }
            }.getOrElse {
                KLogger.e(it) { "failed to resolve secret key path" }
                Outcome.Error("failed to resolve secret key path", PgpFailure.ExportPrivateKeyFailure)
            }
        }

    /**
     * The passphrase gate for private-key export. "No exception" is NOT proof of an unlock:
     * BC's extractPrivateKey returns null for GNU-dummy stubs (gpg --export-secret-subkeys
     * primaries) instead of throwing, and passes the data through untouched for keys stored
     * without passphrase protection — under any passphrase. So the extracted key itself is
     * required, its keyID must match, and an unprotected key is refused outright (the export
     * contract promises passphrase-encrypted armor).
     */
    private fun verifyPassphraseUnlocks(file: File, keyId: Long, passphrase: String): Outcome<String> {
        val ring = FileInputStream(file).use { stream ->
            val factory = PGPObjectFactory(PGPUtil.getDecoderStream(stream), JcaKeyFingerprintCalculator())
            generateSequence { factory.nextObject() }.filterIsInstance<PGPSecretKeyRing>().firstOrNull()
        } ?: return Outcome.Error("no secret key ring in file", PgpFailure.ExportPrivateKeyFailure)

        val secretKey = ring.getSecretKey(keyId)
            ?: return Outcome.Error("secret key not present in ring", PgpFailure.ExportPrivateKeyFailure)
        if (secretKey.s2KUsage == SecretKeyPacket.USAGE_NONE) {
            KLogger.e { "getSecretKeyPath: ${file.name} holds an unprotected secret key; refusing to export" }
            return Outcome.Error("secret key is not passphrase-protected", PgpFailure.ExportPrivateKeyFailure)
        }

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
        return Outcome.Success(file.absolutePath)
    }

    /**
     * The account's key files, in name order, temp staging files excluded. Writers stage
     * `<name>.<random>.tmp` beside their target before the atomic replace (this repository's
     * developer-key import included), and a crashed writer leaves that debris behind; listing
     * it would be worse than noise — the first-in-name-order dedup could hand out a path that
     * is about to vanish. Same suffix contract as DirectoryBundler's sync exclusion, so what
     * the listing ignores is exactly what sync never ships.
     */
    private fun keyFiles(userName: String): List<File> =
        File("$pgpDir$userName")
            .listFiles { file ->
                file.isFile && !file.name.endsWith(DirectoryBundler.TEMP_FILE_SUFFIX)
            }
            .orEmpty()
            .sortedBy { it.name }

    /**
     * Every key entry in the user's key directory, in file-name order so callers that dedup by
     * keyId are deterministic — File.listFiles() order is unspecified. The sort is load-bearing:
     * LocalPgpRepositoryTest's dedup tests rely on it, and without it they degrade to
     * order-dependent flakes. A file that fails to parse is logged and skipped instead of
     * failing the whole listing.
     */
    private fun readKeyEntries(userName: String): List<RingEntry> =
        keyFiles(userName)
            .flatMap { file ->
                catchingCancellable { processKeyRing(file.absolutePath, file.name) }
                    .getOrElse {
                        KLogger.e(it) { "skipping unparseable pgp key file: ${file.name}" }
                        emptyList()
                    }
            }

    override suspend fun getKey(keyId: Long): PgpKeyPair? = withContext(coroutinesContextFacade.io) {
        getKeys().singleOrNull { key -> key.publicKey.keyId == keyId }
    }

    override suspend fun getPreferredSigningKeyId(): Long? = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val user = userPreferences.getUser() as AppUser.LoggedIn
            pgpPreferences.getPreferredSigningKeyId(user.userName)
        }.getOrElse {
            KLogger.w { "Failed to read the preferred signing key" }
            null
        }
    }

    override suspend fun setPreferredSigningKeyId(keyId: Long) {
        withContext(coroutinesContextFacade.io) {
            // A preference write must not turn a completed encryption into a failure.
            catchingCancellable {
                val user = userPreferences.getUser() as AppUser.LoggedIn
                pgpPreferences.setPreferredSigningKeyId(user.userName, keyId)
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
            val pgpSecretRingPath = "$pgpDir${user.userName}${File.separator}${name}_secret_ring.asc"
            val pgpPublicRingPath = "$pgpDir${user.userName}${File.separator}${name}_public_ring.asc"

            // The whole decision-and-write, including key generation, is inside the lock: the
            // `exists()` branch below chooses between generating and re-opening, and acting on that
            // answer after a sync has replaced the file would write a ring built from bytes that are
            // no longer there. A long generation can therefore make a concurrent inbound push
            // exhaust the lock budget and be rejected; the peer retries, and losing a key would not
            // be recoverable.
            inKeyDirectory(user.userName) {
                val secretRingFile = File(pgpSecretRingPath)
                val (pgpSecretRing, pgpPublicRing) = if (!secretRingFile.exists()) {
                    val algo = when (algorithm) {
                        PgpKeyAlgorithm.DSA_SIGN -> DSA
                        PgpKeyAlgorithm.RSA_SIGN -> RSA
                        PgpKeyAlgorithm.ELGAMAL_ENCRYPT -> ELGAMAL
                        PgpKeyAlgorithm.RSA_ENCRYPT -> RSA
                        PgpKeyAlgorithm.ED25519 -> EDDSA
                        PgpKeyAlgorithm.ECDSA_ECDH -> ECDSA
                        PgpKeyAlgorithm.ED25519_X25519 -> ED25519
                        PgpKeyAlgorithm.ED448_X448 -> ED448
                    }
                    val keyRingGenerator = PgpKeys.createPgpKeyRingGenerator(
                        userId = UserId(name = name, email = email, isRevoked = false).toString(),
                        algorithm = algo,
                        length = length,
                        expirationInSeconds = expiration,
                        password = password,
                    )
                    keyRingGenerator.generateSecretKeyRing()
                    val secretRing = keyRingGenerator.generateSecretKeyRing()
                    val publicRing = keyRingGenerator.generatePublicKeyRing()
                    secretRing to publicRing
                } else {
                    val secretRing = pgpClient.getSecretKeyRing(pgpSecretRingPath, password)
                    val publicRing = pgpClient.getPublicKeyRing(pgpPublicRingPath)
                    secretRing to publicRing
                }

                // Secret ring first: a crash between the two leaves the public half lagging, which
                // is the recoverable direction. The reverse would advertise a public key whose
                // private half was never written.
                PgpKeys.saveSecretKeyRingToFile(pgpSecretRing, pgpSecretRingPath, durable)
                PgpKeys.savePublicKeyRingToFile(pgpPublicRing, pgpPublicRingPath, durable)
            }

            Outcome.Success("")
        }.onFailure {
            KLogger.e(it) {
                "failed to create new key"
            }
        }.getOrElse {
            Outcome.Error("failed to create new key", PgpFailure.GeneralPgpError("failed to create new key"))
        }

    }

    override suspend fun encryptPgpMessage(plainText: String, recipient: PgpKeyRef): Outcome<String> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                pgpClient.encryptPgpMessage(plainText, recipient, accountCertificates())
            }.onFailure {
                KLogger.e(it) { "failed to encrypt message" }
            }.getOrNull() ?: Outcome.Error("failed to encrypt message", PgpFailure.EncryptFailure)
        }

    override suspend fun encryptPgpFile(filePath: String, recipient: PgpKeyRef): Outcome<String> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                val certificates = accountCertificates()
                outputFor(filePath, "encrypted") { newFile ->
                    pgpClient.encryptPgpFile(filePath, newFile.absolutePath, recipient, certificates)
                }
            }.onFailure {
                KLogger.e(it) { "failed to encrypt file" }
            }.getOrNull() ?: Outcome.Error("failed to encrypt file", PgpFailure.EncryptFailure)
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
                outputFor(encryptedFilePath, "decrypted") { newFile ->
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
                outputFor(plainFilePath, "signed") { newFile ->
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

    override suspend fun verifyClearSignature(encryptedText: String, publicKeyPath: String): Outcome<Unit> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                pgpClient.verifyClearSignature(encryptedText, publicKeyPath)
            }.onFailure {
                KLogger.e(it) { "failed to verify signature, ${it.message}" }
            }.getOrNull() ?: Outcome.Error("failed to verify signature", PgpFailure.SignVerifyFailure)
        }

    override suspend fun verifyClearSignatureFile(encryptedFilePath: String, publicKeyPath: String): Outcome<Unit> =
        withContext(coroutinesContextFacade.io) {
            catchingCancellable {
                pgpClient.verifyClearSignatureFile(encryptedFilePath, publicKeyPath)
            }.onFailure {
                KLogger.e(it) { "failed to verify signature, ${it.message}" }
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
    ): Outcome<String> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            pgpClient.signAndEncrypt(plainText, recipient, signer, keyPassword, accountCertificates())
        }.getOrElse {
            KLogger.e(it) { "failed to sign and encrypt" }
            Outcome.Error("failed to sign and encrypt", PgpFailure.SignAndEncryptFailure)
        }
    }

    override suspend fun signAndEncryptFile(
        plainFilePath: String,
        recipient: PgpKeyRef,
        signer: PgpKeyRef,
        keyPassword: String
    ): Outcome<String> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            val certificates = accountCertificates()
            outputFor(plainFilePath, "encrypted_signed") { newFile ->
                pgpClient.signAndEncryptFile(
                    plainFilePath = plainFilePath,
                    newFilePath = newFile.absolutePath,
                    recipient = recipient,
                    signer = signer,
                    keyPassword = keyPassword,
                    account = certificates,
                )
            }
        }.getOrElse {
            KLogger.e(it) { "failed to sign and encrypt file" }
            Outcome.Error("failed to sign and encrypt", PgpFailure.SignAndEncryptFailure)
        }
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
            outputFor(encryptedFilePath, "decrypted_verified") { newFile ->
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
            val algorithmDetails = when (algorithm) {
                PgpKeyAlgorithm.DSA_SIGN -> {
                    AlgorithmDetails(
                        algorithm = "DSA",
                        type = PGPPublicKey.DSA,
                        flags = KeyFlags.SIGN_DATA
                    )
                }
                PgpKeyAlgorithm.RSA_SIGN -> {
                    AlgorithmDetails(
                        algorithm = "RSA",
                        type = PGPPublicKey.RSA_GENERAL,
                        flags = KeyFlags.SIGN_DATA
                    )
                }
                PgpKeyAlgorithm.ELGAMAL_ENCRYPT -> {
                    AlgorithmDetails(
                        algorithm = "ElGamal",
                        type = PGPPublicKey.ELGAMAL_ENCRYPT,
                        flags = KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE
                    )
                }
                PgpKeyAlgorithm.RSA_ENCRYPT -> {
                    AlgorithmDetails(
                        algorithm = "RSA",
                        type = PGPPublicKey.RSA_GENERAL,
                        flags = KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE
                    )
                }
                // Adding a subkey to an existing ring goes through PgpClient.addSubKey, which
                // dispatches on an algorithm *string* and only knows RSA, DSA and ElGamal. Every
                // curve option is refused here rather than silently falling back to RSA, which is
                // what that method's own `else` branch would do.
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
                    algorithm = algorithmDetails.algorithm,
                    length = length,
                    keyFlags = algorithmDetails.flags,
                    expirationTimeInSeconds = expiration,
                )
            }

            Outcome.Success(Unit)
        }.getOrElse {
            KLogger.e(it) { "failed to add sub key" }
            it.toPgpOutcome("failed to add sub key", PgpFailure.AddSubKeyFailure)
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

            // Import used to be a bare file copy: anything the picker returned landed in the key
            // directory and "succeeded", then vanished from the listing because it never parsed.
            // Decide before writing, and say why when the answer is no.
            when (val support = FileInputStream(source.toFile()).use { inspectKeyRingSupport(it) }) {
                is PgpKeyRingSupport.NotAKeyRing ->
                    return@catchingCancellable Outcome.Error(
                        "that file is not an OpenPGP key ring",
                        PgpFailure.ImportKeyFailure,
                    )

                is PgpKeyRingSupport.UnsupportedAlgorithm ->
                    return@catchingCancellable Outcome.Error(
                        "this key uses algorithm ${support.algorithmId}, which this version cannot read",
                        PgpFailure.UnsupportedKeyAlgorithm(support.algorithmId),
                    )

                is PgpKeyRingSupport.Supported -> Unit
            }

            // Only the write is locked. Everything above inspected the SOURCE file, which is
            // outside the artifact directory, so there is no read here to keep atomic with it.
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
                    DirectoryBundler.preserveBeforeOverwriting(
                        File("$pgpDir${user.userName}"),
                        source.fileName.toString(),
                    )
                    DurableFiles.replace(staged, destination.toFile())
                } finally {
                    staged.delete()
                }
            }

            Outcome.Success(Unit)
        }.onFailure {
            KLogger.e(it) { "failed to copy import file" }
        }.getOrElse {
            Outcome.Error("failed to import file", PgpFailure.ImportKeyFailure)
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

    override suspend fun deletePgpKey(keyId: Long): Outcome<Unit> = withContext(coroutinesContextFacade.io) {
        catchingCancellable {
            // Delete EVERY file that carries this key, by scanning the key directory — not the
            // single path recorded on the listed entry. A keypair lives in two files
            // (<name>_public_ring.asc + <name>_secret_ring.asc), and processKeyRing emits a
            // public-typed entry from the SECRET ring too; getKeys' last-file-wins dedup then
            // pointed the listed public entry's path at the secret file, so the old
            // delete-by-recorded-path removed the secret file twice and left the public ring
            // behind — the key stayed in the list until a second delete.
            val user = userPreferences.getUser() as AppUser.LoggedIn
            var deletedAny = false
            // Each file is parsed to decide whether it holds only this key, and then deleted on the
            // strength of that answer - read and delete both inside, or a sync could replace a ring
            // between the two and the delete would remove a file nobody inspected.
            inKeyDirectory(user.userName) {
                val entries = readKeyEntries(user.userName)
                if (entries.ambiguousId(keyId)) {
                    return@inKeyDirectory Outcome.Error("Multiple keys share this ID", PgpFailure.DeleteKeyPairFailure)
                }
                entries.groupBy { it.key.path }.forEach { (path, fileEntries) ->
                    val file = File(path)
                    val primaries = fileEntries.map { it.key }
                    if (primaries.none { it.keyId == keyId }) return@forEach
                    if (primaries.any { it.keyId != keyId }) {
                        // Mixed-ring file (e.g. an imported collection): deleting the whole file would
                        // take unrelated keys with it. Leave it and surface the partial delete.
                        KLogger.e { "deletePgpKey: ${file.name} also contains other keys; not deleting it" }
                        return@forEach
                    }
                    if (file.delete()) deletedAny = true
                }
                if (deletedAny) {
                    Outcome.Success(Unit)
                } else {
                    Outcome.Error("key not found", PgpFailure.DeleteKeyPairFailure)
                }
            }
        }.onFailure {
            KLogger.e(it) { "failed to delete key pair" }
        }.getOrElse {
            Outcome.Error("failed to delete key pair", PgpFailure.DeleteKeyPairFailure)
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
     * An unreadable file answers [PgpKeyRingSupport.NotAKeyRing], which callers treat as "no
     * objection" — they have their own handling for a file that will not parse.
     */
    private fun supportOf(filePath: String): PgpKeyRingSupport =
        catchingCancellable { FileInputStream(filePath).use { inspectKeyRingSupport(it) } }
            .getOrElse { PgpKeyRingSupport.NotAKeyRing }

    private fun processKeyRing(filePath: String, fileName: String): List<RingEntry> {
        val result = mutableListOf<RingEntry>()
        FileInputStream(filePath).use { fileStream ->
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
