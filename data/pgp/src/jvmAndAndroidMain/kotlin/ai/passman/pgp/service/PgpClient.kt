package ai.passman.pgp.service

import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.keys.model.DSA
import ai.passman.keys.model.ELGAMAL
import ai.passman.keys.model.RSA
import ai.passman.pgp.SelectedKeyUnavailableException
import ai.passman.pgp.toPgpOutcome
import ai.passman.pgp.unlocking
import ai.passman.domain.base.catchingCancellable
import ai.passman.pgp.utils.KeyRingSlot
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.UNSAFE_KEY_EDIT
import ai.passman.pgp.utils.changeSecretKeyPassword
import ai.passman.crypto.io.DurableFiles
import ai.passman.crypto.io.DurableWriter
import ai.passman.pgp.utils.PgpKeys
import ai.passman.logging.KLogger
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.domain.pgp.model.PgpVerifiedText
import ai.passman.domain.pgp.model.UserIdAction
import java.io.*
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.util.*
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.bcpg.sig.RevocationReasonTags
import org.bouncycastle.openpgp.*
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyDecryptorBuilder


/**
 * A temp file owner-only **from creation**, for staging cleartext.
 *
 * `File.createTempFile` opens at 0666 and lets the umask narrow it, so on a normal account the file
 * exists at 0644 until a chmod lands — and what goes into this one is the secret in plaintext, not
 * a sealed blob. The permissions used to be applied afterwards with `setReadable`/`setWritable`,
 * which is both a window and a read-modify-write; passing them as a creation attribute leaves
 * neither. See `SecureFiles` in the repo layer for the measurements behind that.
 */
private fun ownerOnlyTempFile(prefix: String, suffix: String): File = try {
    Files.createTempFile(
        prefix,
        suffix,
        PosixFilePermissions.asFileAttribute(
            setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
        ),
    ).toFile()
} catch (_: UnsupportedOperationException) {
    File.createTempFile(prefix, suffix) // Windows: no POSIX bits to set.
}

class PgpClient(
    /**
     * Injectable only so a test can make a ring write fail part-way. Production always uses
     * [DurableFiles].
     *
     * Passphrase failures occur before writing. Injecting a write failure also exercises
     * preservation of the live file after the replacement has been staged.
     */
    private val durable: DurableWriter = DurableFiles,
) {
    fun getPublicKey(filePath: String): Result<PGPPublicKey> {
        return catchingCancellable {
            PgpKeys.readPublicKey(filePath)
        }.onFailure {
            KLogger.e(it) { "failed to read public key" }
        }
    }

    fun getSecretKey(filePath: String): Result<PGPSecretKey> {
        return catchingCancellable {
            PgpKeys.readSecretKey(filePath)
        }.onFailure {
            KLogger.e(it) { "failed to read secret key" }
        }
    }

    fun encryptPgpMessage(
        plainText: String,
        recipient: PgpKeyRef,
        account: List<PGPPublicKeyRing> = emptyList(),
    ): Outcome<String> {
        return catchingCancellable {
            KLogger.d { "encryptPgpMessage" }
            val encryptOutput = ByteArrayOutputStream()

            // The plaintext secret is briefly staged to a temp file for the OpenPGP
            // literal-data generator. Restrict it to the owner and guarantee deletion so
            // the cleartext never lingers in the system temp dir.
            val plain = ownerOnlyTempFile("plaintext", ".txt").apply { deleteOnExit() }
            try {
                plain.writeText(plainText)

                val pubKey = PgpKeys.readPublicKey(recipient, account)
                pubKey.let { PgpHelper.encryptFile(encryptOutput, plain, it, armor = true, withIntegrityCheck = true) }
            } finally {
                plain.delete()
            }

            val encrypted = ByteArrayInputStream(encryptOutput.toByteArray())

            val contentBuilder = StringBuilder()
            BufferedReader(InputStreamReader(encrypted)).use { br ->
                var line: String?
                while (br.readLine().also { line = it } != null) {
                    contentBuilder.append(line).append("\n")
                }
            }

            Outcome.Success(contentBuilder.toString())
        }.getOrElse {
            KLogger.e(it) { "failed to encrypt" }
            it.toPgpOutcome("failed to encrypt", PgpFailure.EncryptFailure)
        }
    }

    fun encryptPgpFile(
        filePath: String,
        newFilePath: String,
        recipient: PgpKeyRef,
        account: List<PGPPublicKeyRing> = emptyList(),
    ): Outcome<String> {
        return catchingCancellable {
            KLogger.d { "encrypt: $filePath" }
            val pubKey = PgpKeys.readPublicKey(recipient, account)
            val plainFile = File(filePath)

            val encryptedFile = File(newFilePath)
            encryptedFile.outputStream().use { out ->
                PgpHelper.encryptFile(out, plainFile, pubKey, armor = true, withIntegrityCheck = true)
            }

            Outcome.Success(encryptedFile.absolutePath)
        }.getOrElse {
            KLogger.e(it) { "failed to encrypt" }
            it.toPgpOutcome("failed to encrypt", PgpFailure.EncryptFailure)
        }
    }

    /**
     * The bytes with one trailing newline, added only if there is not one already.
     *
     * Clear-signing canonicalises the text it covers, and a document with no final newline signs to
     * something a verifier reconstructs differently — which is why this was here at all. It stays,
     * as a copy: what it must never do is edit the file on disk.
     */
    private fun ByteArray.withTrailingNewline(): ByteArray =
        if (isNotEmpty() && last() == NEWLINE) this else this + NEWLINE

    fun decryptPgpMessage(encryptedText: String, recipient: PgpKeyRef, keyPassword: String): Outcome<PgpDecryption> {
        return catchingCancellable {
            val cryptedText = ByteArrayInputStream(encryptedText.toByteArray())

            val plainText = ByteArrayOutputStream()
            val secretKey = PgpKeys.loadSecretKeyRing(recipient)
            val signature = PgpHelper.decryptFile(cryptedText, plainText, secretKey, keyPassword)

            // The decrypted bytes, decoded — not reassembled line by line.
            //
            // The old loop appended "\n" after every line and then tried to drop the one it had
            // added with `deleteAt(indexOf(last()))`. `last()` is that trailing newline and
            // `indexOf` finds the FIRST one, so every multi-line message came back with an interior
            // line break missing; on an empty message `last()` threw. Decoding the bytes is also the
            // only way the plaintext survives verbatim: the reader silently turned CRLF into LF.
            Outcome.Success(PgpDecryption(plainText.toByteArray().decodeToString(), signature))
        }.getOrElse {
            KLogger.e(it) { "failed to decrypt message" }
            it.toPgpOutcome("failed to decrypt message", PgpFailure.DecryptFailure)
        }
    }

    // OpenPGP streams the literal packet out before the MDC over it can be checked, so nothing
    // PgpHelper.decryptFile writes may reach newFilePath until that call has returned.
    fun decryptPgpFile(encryptedFilePath: String, newFilePath: String, recipient: PgpKeyRef, keyPassword: String): Outcome<PgpDecryption> {
        return catchingCancellable {
            val secretKey = PgpKeys.loadSecretKeyRing(recipient)
            val decryptedFile = File(newFilePath)
            // DurableWriter's block returns Unit. The status is available only once the write succeeds.
            lateinit var signature: PgpSignatureStatus
            durable.write(decryptedFile) { out ->
                FileInputStream(File(encryptedFilePath)).use { input ->
                    signature = PgpHelper.decryptFile(input, out, secretKey, keyPassword)
                }
            }

            Outcome.Success(PgpDecryption(decryptedFile.absolutePath, signature))
        }.getOrElse {
            KLogger.e(it) { "failed to decrypt file" }
            it.toPgpOutcome("failed to decrypt file", PgpFailure.DecryptFailure)
        }
    }

    fun clearSign(
        plainText: String,
        signer: PgpKeyRef,
        keyPassword: String,
        account: List<PGPPublicKeyRing> = emptyList(),
    ): Outcome<String> {
        return catchingCancellable {
                val privKey = PgpKeys.readSecretKey(signer, account)

                val text = StringBuilder(plainText).append("\n").toString()

                Outcome.Success(
                    String(PgpHelper.clearSign(text.toByteArray(), privKey, keyPassword.toCharArray(), "SHA512"))
                )
            }.getOrElse {
                KLogger.e(it) { "failed to sign" }
                it.toPgpOutcome("failed to sign", PgpFailure.SignFailure)
            }
        }

    fun clearSignFile(
        plainFilePath: String,
        newFilePath: String,
        signer: PgpKeyRef,
        keyPassword: String,
        account: List<PGPPublicKeyRing> = emptyList(),
    ): Outcome<String> {
        return catchingCancellable {
            val privKey = PgpKeys.readSecretKey(signer, account)
            val fileToSign = File(plainFilePath)
            // The newline goes on the bytes being signed, never on the user's file. This used to
            // `appendBytes` to the document itself, so signing something modified it.
            val signed = PgpHelper.clearSign(
                fileToSign.readBytes().withTrailingNewline(),
                privKey,
                keyPassword.toCharArray(),
                "SHA512",
            )
            val signedFile = File(newFilePath)
            signedFile.writeBytes(signed)
            Outcome.Success(signedFile.absolutePath)
        }.getOrElse {
            KLogger.e(it) { "failed to sign" }
            it.toPgpOutcome("failed to sign", PgpFailure.SignFailure)
        }
    }

    fun sign(
        plainText: String,
        signer: PgpKeyRef,
        passPhrase: String,
        armor: Boolean,
        digestName: String,
        account: List<PGPPublicKeyRing> = emptyList(),
    ): Outcome<String> {
        return catchingCancellable {
            val privKey = PgpKeys.readSecretKey(signer, account)

            val text = StringBuilder(plainText).append("\n").toString()

            Outcome.Success(
                String(PgpHelper.sign(text.toByteArray(), privKey, passPhrase, armor, digestName))
            )
        }.getOrElse {
            KLogger.e(it) { "failed to sign" }
            it.toPgpOutcome("failed to sign", PgpFailure.SignFailure)
        }
    }

    /** Verify a clear-signed text against the chosen certificate. [account] supplies other copies of it. */
    fun verifyClearSignature(
        signedText: String,
        signer: PgpKeyRef,
        account: List<PGPPublicKeyRing> = emptyList(),
    ): Outcome<PgpVerifiedText> =
        verifyClearSigned(signer, account) { StringBuilder(signedText).append("\n").toString().toByteArray() }

    fun verifyClearSignatureFile(
        filePath: String,
        signer: PgpKeyRef,
        account: List<PGPPublicKeyRing> = emptyList(),
    ): Outcome<PgpVerifiedText> =
        // Verification is a read. It used to append a newline to the signed file first, which
        // grew the file by a byte on every check — cumulative damage to the very artifact whose
        // integrity was being confirmed.
        verifyClearSigned(signer, account) { File(filePath).readBytes() }

    private fun verifyClearSigned(
        signer: PgpKeyRef,
        account: List<PGPPublicKeyRing>,
        message: () -> ByteArray,
    ): Outcome<PgpVerifiedText> =
        catchingCancellable {
            val chosen = { ring: PGPPublicKeyRing ->
                ring.publicKey.fingerprint.toHexString().equals(signer.primaryFingerprint, ignoreCase = true)
            }
            // Only the chosen certificate can be the signer; other copies of it in the account
            // still contribute their revocations and expiry.
            val selected = PgpKeys.readCertificates(File(signer.path)).filter(chosen)
            if (selected.isEmpty()) throw SelectedKeyUnavailableException()
            Outcome.Success(PgpHelper.verifyClearSign(message(), selected + account.filter(chosen)))
        }.getOrElse {
            KLogger.e { "failed to verify clear signature: ${it::class.simpleName}" }
            it.toPgpOutcome("failed to verify clear signature", PgpFailure.SignVerifyFailure)
        }

    fun verifySignature(signatureText: String, publicKeyPath: String): Outcome<Unit> {
        return catchingCancellable {
            val text = StringBuilder(signatureText).append("\n").toString()

            if (PgpHelper.verifySignature(text.toByteArray(), publicKeyPath)) {
                Outcome.Success(Unit)
            } else {
                Outcome.Error("failed to verify signature", PgpFailure.SignVerifyFailure)
            }
        }.getOrElse {
            KLogger.e(it) { "failed to verify signature" }
            Outcome.Error("failed to verify signature", PgpFailure.SignVerifyFailure)
        }
    }

    fun signAndEncrypt(
        plainText: String,
        recipient: PgpKeyRef,
        signer: PgpKeyRef,
        keyPassword: String,
        account: List<PGPPublicKeyRing> = emptyList(),
    ): Outcome<String> {
        return catchingCancellable {
            val privateKeyIn = PgpKeys.readSecretKey(signer, account)
            val publicKeyIn = PgpKeys.readPublicKey(recipient, account)

            Outcome.Success(
                String(PgpHelper.signAndEncrypt(plainText.encodeToByteArray(), privateKeyIn, keyPassword, publicKeyIn, true))
            )
        }.getOrElse {
            KLogger.e(it) { "failed to sign and encrypt" }
            it.toPgpOutcome("failed to sign and encrypt", PgpFailure.SignAndEncryptFailure)
        }
    }

    fun signAndEncryptFile(
        plainFilePath: String,
        newFilePath: String,
        recipient: PgpKeyRef,
        signer: PgpKeyRef,
        keyPassword: String,
        account: List<PGPPublicKeyRing> = emptyList(),
    ): Outcome<String> {
        return catchingCancellable {
            val privateKeyIn = PgpKeys.readSecretKey(signer, account)
            val publicKeyIn = PgpKeys.readPublicKey(recipient, account)

            val plainFile = File(plainFilePath)

            val encryptedFile = File(newFilePath)
            // In memory, like the clear-sign path: the document being encrypted is not this
            // method's to rewrite.
            val resultBytes = PgpHelper.signAndEncrypt(
                plainFile.readBytes(),
                privateKeyIn,
                keyPassword,
                publicKeyIn,
                true,
            )
            encryptedFile.writeBytes(resultBytes)

            Outcome.Success(encryptedFile.absolutePath)
        }.getOrElse {
            KLogger.e(it) { "failed to sign and encrypt" }
            it.toPgpOutcome("failed to sign and encrypt", PgpFailure.SignAndEncryptFailure)
        }
    }

    private fun signerLookup(signerKeyPaths: List<String>): (Long) -> List<PgpHelper.SignerCandidate> = { keyId ->
        val certificates = signerKeyPaths.flatMap { path ->
            val file = File(path)
            catchingCancellable { PgpKeys.readCertificates(file) }.getOrElse {
                // Parser exceptions can contain the path or bytes from the file.
                KLogger.w { "Skipping unreadable PGP key file: ${file.name}" }
                emptyList()
            }
        }
        PgpHelper.signerCandidates(certificates, keyId)
    }

    fun verifyAndDecrypt(
        encryptedText: String,
        recipient: PgpKeyRef,
        keyPassword: String,
        signerKeyPaths: List<String>,
    ): Outcome<PgpDecryption> {
        return catchingCancellable {
            val secretRing = PgpKeys.loadSecretKeyRing(recipient)

            val text = StringBuilder(encryptedText).append("\n").toString()

            val result = PgpHelper.decryptAndVerify(text.toByteArray(), secretRing, keyPassword, signerLookup(signerKeyPaths))
            Outcome.Success(PgpDecryption(String(result.bytes), result.signature))
        }.getOrElse {
            KLogger.e(it) { "failed to decrypt and verify" }
            it.toPgpOutcome("failed to decrypt and verify", PgpFailure.DecryptAndVerifyFailure)
        }
    }

    fun verifyAndDecryptFile(
        encryptedFilePath: String,
        newFile: File,
        recipient: PgpKeyRef,
        keyPassword: String,
        signerKeyPaths: List<String>,
    ): Outcome<PgpDecryption> {
        return catchingCancellable {
            val secretRing = PgpKeys.loadSecretKeyRing(recipient)
            val result = PgpHelper.decryptAndVerify(
                File(encryptedFilePath).readBytes(), secretRing, keyPassword, signerLookup(signerKeyPaths),
            )
            // The writer owns the staging file. Only the repository knows if it reserved the target.
            durable.write(newFile) { it.write(result.bytes) }
            Outcome.Success(PgpDecryption(newFile.absolutePath, result.signature))
        }.getOrElse {
            KLogger.e(it) { "failed to decrypt and verify" }
            it.toPgpOutcome("failed to decrypt and verify", PgpFailure.DecryptAndVerifyFailure)
        }
    }

    fun getSecretKeyRing(filePath: String, password: String): PGPSecretKeyRing {
        val keyRingFile = File(filePath)
        return PgpKeys.getSecretKeyRing(keyRingFile.readBytes(), password)
    }

    fun getPublicKeyRing(filePath: String): PGPPublicKeyRing {
        val keyRingFile = File(filePath)
        return PgpKeys.getPublicKeyRing(keyRingFile.readBytes())
    }

    fun createKeyPair(): PGPKeyPair {
        return PgpKeys.createKeyPair(4096, RSA)
    }

    fun addPgpKeyPairToRings(
        pgpPublicRing: PGPPublicKeyRing,
        pgpSecretRing: PGPSecretKeyRing,
        keyPair: PGPKeyPair,
        email: String,
        password: String,
    ) {
        PgpKeys.addNewKeyPairToSecretRing(pgpSecretRing, keyPair, email, password.toCharArray())
        PgpKeys.addPublicKeyToRing(pgpPublicRing, keyPair)
    }

    /** The two independently stored copies of the selected certificate, read before any edit. */
    private inner class KeyFiles(pair: PgpKeyPair) {
        private val selected = requireNotNull(pair.secretKey)
        private val fingerprint = selected.fingerprint.ifEmpty { pair.publicKey.fingerprint }
        private val secretFile = File(selected.path)
        private val publicFile = File(pair.publicKey.path)
        private val secretBytes = secretFile.readBytes()
        private val secretSlot = KeyRingSlot.locate(secretBytes, fingerprint, PGPSecretKeyRing::class.java)
        private val publicSlot = KeyRingSlot.locate(publicFile.readBytes(), fingerprint, PGPPublicKeyRing::class.java)
        val secret = secretSlot.ring
        val public = publicSlot.ring

        init {
            // Legacy single-ring callers can omit the fingerprint.
            if (!secret.publicKey.hasFingerprint(public.publicKey.fingerprint)) throw PGPException(UNSAFE_KEY_EDIT)
        }

        fun subkeys(id: String): Pair<PGPPublicKey, PGPPublicKey> {
            fun PGPKeyRing.findSubkey() = publicKeys.asSequence().singleOrNull { it.keyID.toString() == id }
                ?.takeUnless { it.isMasterKey } ?: throw PGPException(UNSAFE_KEY_EDIT)

            val secretCopy = secret.findSubkey()
            val publicCopy = public.findSubkey()
            if (!secretCopy.hasFingerprint(publicCopy.fingerprint)) throw PGPException(UNSAFE_KEY_EDIT)
            return secretCopy to publicCopy
        }

        fun write(updatedSecret: PGPSecretKeyRing, updatedPublic: PGPPublicKeyRing, removedFingerprint: ByteArray? = null) {
            writeKeyFiles(
                secretFile, secretBytes, secretSlot.replacedWith(updatedSecret, removedFingerprint),
                publicFile, publicSlot.replacedWith(updatedPublic, removedFingerprint),
            )
        }
    }

    /**
     * Add, revoke or remove [userId] on the selected certificate.
     *
     * Only the selected ring changes, in the secret file and in the public file; every other ring
     * in either keeps its bytes (see [KeyRingSlot]). Both files are parsed, edited and checked in
     * full before either is written, and the secret file is put back if the public one cannot be.
     */
    fun modifyUserId(keyPair: PgpKeyPair, userId: String, password: String, action: UserIdAction) {
        val files = KeyFiles(keyPair)
        val secretKey = files.secret.secretKey
        val publicKey = files.public.publicKey

        // The passphrase is checked for every action, removal included, before anything is written.
        val pgpPrivateKey = unlocking {
            secretKey.extractPrivateKey(
                JcePBESecretKeyDecryptorBuilder()
                    .setProvider(BouncyCastleRegistry.provider).build(password.toCharArray())
            )
        }

        val (secretPrimary, publicPrimary) = if (action == UserIdAction.REMOVE) {
            val secret = PGPPublicKey.removeCertification(secretKey.publicKey, userId)
            val public = PGPPublicKey.removeCertification(publicKey, userId)
            if (secret == null && public == null) throw PGPException(UNSAFE_KEY_EDIT)
            (secret ?: secretKey.publicKey) to (public ?: publicKey)
        } else {
            val signerBuilder = JcaPGPContentSignerBuilder(publicKey.algorithm, HashAlgorithmTags.SHA256)
            val signatureGenerator = PGPSignatureGenerator(signerBuilder, publicKey)

            if (action == UserIdAction.REVOKE) {
                signatureGenerator.init(PGPSignature.CERTIFICATION_REVOCATION, pgpPrivateKey)
            } else {
                signatureGenerator.init(PGPSignature.POSITIVE_CERTIFICATION, pgpPrivateKey)
                // Carry the key's expiry, so the new ID's certification cannot read as "never expires"
                // once the IDs that state it are revoked.
                val lifetime = with(PgpHelper) { publicKey.keyLifetimeSeconds(System.currentTimeMillis()) }
                if (lifetime > 0) {
                    signatureGenerator.setHashedSubpackets(
                        PGPSignatureSubpacketGenerator().apply { setKeyExpirationTime(false, lifetime) }.generate(),
                    )
                }
            }

            val signature = signatureGenerator.generateCertification(userId, publicKey)
            PGPPublicKey.addCertification(secretKey.publicKey, userId, signature) to
                PGPPublicKey.addCertification(publicKey, userId, signature)
        }

        files.write(
            PGPSecretKeyRing.insertOrReplacePublicKey(files.secret, secretPrimary),
            PGPPublicKeyRing.insertPublicKey(files.public, publicPrimary),
        )
    }

    fun addSubKey(
        keyPair: PgpKeyPair,
        passphrase: String,
        algorithm: String,
        length: Int,
        keyFlags: Int,
        expirationTimeInSeconds: Long,
    ) {
        val files = KeyFiles(keyPair)
        val secretKey = files.secret.secretKey
        val publicKey = files.public.publicKey

        val algo = when (algorithm) {
            "RSA" -> RSA
            "DSA" -> DSA
            "ElGamal" -> ELGAMAL
            else -> RSA
        }
        val provider = BcPGPDigestCalculatorProvider()

        // Checked before a key is generated, as loading the ring used to check it.
        val pgpPrivateKey = unlocking {
            secretKey!!.extractPrivateKey(
                BcPBESecretKeyDecryptorBuilder(provider).build(passphrase.toCharArray())
            )
        }

        val newKeyPair = PgpKeys.createKeyPair(length, algo)
        val contentSignerBuilder: PGPContentSignerBuilder =
            BcPGPContentSignerBuilder(
                publicKey.algorithm,
                HashAlgorithmTags.SHA512,
//                when (algorithm) {
//                    "RSA" -> PublicKeyAlgorithmTags.RSA_GENERAL
//                    // "DSA" -> PublicKeyAlgorithmTags.DSA
//                    else -> PublicKeyAlgorithmTags.RSA_GENERAL
//                },
//                HashAlgorithmTags.SHA512,
            )

        val subPacketGenerator = PGPSignatureSubpacketGenerator()
        subPacketGenerator.setKeyFlags(false, keyFlags)
        if (expirationTimeInSeconds > 0) {
            subPacketGenerator.setKeyExpirationTime(false, expirationTimeInSeconds)
        }
        if (keyFlags and KeyFlags.SIGN_DATA != 0) {
            // BC treats RSA_GENERAL as encryption-capable and skips the automatic back signature.
            val subkey = newKeyPair.publicKey
            val signer = BcPGPContentSignerBuilder(subkey.algorithm, HashAlgorithmTags.SHA512)
            val back = PGPSignatureGenerator(signer, subkey).apply {
                init(PGPSignature.PRIMARYKEY_BINDING, newKeyPair.privateKey)
                setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                    setSignatureCreationTime(false, subkey.creationTime)
                }.generate())
            }.generateCertification(publicKey, subkey)
            subPacketGenerator.addEmbeddedSignature(false, back)
        }

        // bcpg only supports SHA-1 for the secret-key checksum; the S2K digest is SHA-256.
        val sha1Calc = provider[HashAlgorithmTags.SHA1]

        val secretKeyEncryptor = PgpKeys.createSecretKeyEncryptor(passphrase.toCharArray())

        val signatureSubpacketVector = subPacketGenerator.generate()

        val newSubKey = PGPSecretKey(
            PGPKeyPair(publicKey, pgpPrivateKey),
            newKeyPair,
            sha1Calc,
            signatureSubpacketVector,
            null,
            contentSignerBuilder,
            secretKeyEncryptor,
        )

        files.write(
            PGPSecretKeyRing.insertSecretKey(files.secret, newSubKey),
            PGPPublicKeyRing.insertPublicKey(files.public, newSubKey.publicKey),
        )
    }

    fun removeSubkey(
        keyPair: PgpKeyPair,
        passphrase: String,
        subkeyId: String,
    ) {
        val files = KeyFiles(keyPair)

        // Loading the ring used to check the passphrase; removal still requires it.
        unlocking {
            files.secret.secretKey.extractPrivateKey(
                BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(passphrase.toCharArray())
            )
        }

        val (secretCopy, publicCopy) = files.subkeys(subkeyId)
        val secretKey = files.secret.getSecretKey(secretCopy.fingerprint)
        val updatedSecret = if (secretKey != null) {
            PGPSecretKeyRing.removeSecretKey(files.secret, secretKey)
        } else {
            // BC has no remove operation for an extra public key. Reattach every other extra,
            // refusing if BC's key-ID lookup would replace a key instead of inserting it.
            var kept = PGPSecretKeyRing(files.secret.secretKeys.asSequence().toList())
            for (extra in files.secret.extraPublicKeys) {
                if (extra.hasFingerprint(secretCopy.fingerprint)) continue
                if (kept.getPublicKey(extra.keyID) != null) throw PGPException(UNSAFE_KEY_EDIT)
                kept = PGPSecretKeyRing.insertOrReplacePublicKey(kept, extra)
            }
            kept
        }
        files.write(
            updatedSecret,
            PGPPublicKeyRing.removePublicKey(files.public, publicCopy),
            removedFingerprint = secretCopy.fingerprint,
        )
    }

    fun revokeSubkey(
        keyPair: PgpKeyPair,
        passphrase: String,
        subkeyId: String,
    ) {
        val files = KeyFiles(keyPair)
        val (secretCopy, publicCopy) = files.subkeys(subkeyId)
        val secretKey = files.secret.secretKey
        val publicKey = files.public.publicKey

        val pgpPrivateKey = unlocking {
            secretKey!!.extractPrivateKey(
                JcePBESecretKeyDecryptorBuilder()
                    .setProvider(BouncyCastleRegistry.provider).build(passphrase.toCharArray())
            )
        }

        val signerBuilder = BcPGPContentSignerBuilder(publicKey.algorithm, HashAlgorithmTags.SHA256)
        val signatureGenerator = PGPSignatureGenerator(signerBuilder, publicKey)
        val subHashedPacketsGen = PGPSignatureSubpacketGenerator()

        subHashedPacketsGen.setRevocationReason(true, RevocationReasonTags.NO_REASON, "")
        subHashedPacketsGen.setSignatureCreationTime(true, Date())
        signatureGenerator.setHashedSubpackets(subHashedPacketsGen.generate())

        signatureGenerator.init(PGPSignature.SUBKEY_REVOCATION, pgpPrivateKey)
        val signature = signatureGenerator.generateCertification(publicKey, publicCopy)
        files.write(
            PGPSecretKeyRing.insertOrReplacePublicKey(files.secret, PGPPublicKey.addCertification(secretCopy, signature)),
            PGPPublicKeyRing.insertPublicKey(files.public, PGPPublicKey.addCertification(publicCopy, signature)),
        )
    }

    fun changePassword(
        keyPair: PgpKeyPair,
        oldPassword: String,
        newPassword: String,
    ) {
        val selected = requireNotNull(keyPair.secretKey)
        val file = File(selected.path)
        val fingerprint = selected.fingerprint.ifEmpty { keyPair.publicKey.fingerprint }
        val updated = changeSecretKeyPassword(file.readBytes(), fingerprint, oldPassword, newPassword)
        durable.write(file) { it.write(updated) }
    }

    /**
     * Publish an edited secret file and its public file, both already checked in full.
     *
     * Secret file first, deliberately. Each write is durable on its own but the pair is not one
     * transaction, so a crash between them leaves one file newer than the other. Public-lagging
     * means a subkey exists privately and is not yet advertised; secret-lagging would advertise a
     * public subkey whose private half was never written, which is the unrecoverable direction.
     * A public write that fails with an exception puts the secret file back, so the pair never
     * disagrees through an error the app saw.
     */
    private fun writeKeyFiles(
        secretFile: File,
        originalSecret: ByteArray,
        updatedSecret: ByteArray,
        publicFile: File,
        updatedPublic: ByteArray,
    ) {
        // Two independent edits of one file would each drop the other's change.
        if (secretFile.canonicalFile == publicFile.canonicalFile) throw PGPException(UNSAFE_KEY_EDIT)
        durable.write(secretFile) { it.write(updatedSecret) }
        try {
            durable.write(publicFile) { it.write(updatedPublic) }
        } catch (failure: Throwable) {
            try {
                durable.write(secretFile) { it.write(originalSecret) }
            } catch (restore: Exception) {
                failure.addSuppressed(restore)
            }
            throw failure
        }
    }

    private companion object {
        const val NEWLINE: Byte = '\n'.code.toByte()
    }
}
