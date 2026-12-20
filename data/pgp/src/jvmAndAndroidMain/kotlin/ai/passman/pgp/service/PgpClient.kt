package ai.passman.pgp.service

import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.keys.model.DSA
import ai.passman.keys.model.ELGAMAL
import ai.passman.keys.model.RSA
import ai.passman.pgp.toPgpOutcome
import ai.passman.pgp.unlocking
import ai.passman.domain.base.catchingCancellable
import ai.passman.pgp.utils.PgpHelper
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
import ai.passman.domain.pgp.model.UserIdAction
import java.io.*
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.util.*
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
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
     * There is no other way to provoke it. Every writer below loads the ring first, and
     * `PgpKeys.getSecretKeyRing` validates the passphrase at load, so a wrong passphrase throws
     * before any stream opens; `encode` builds the whole ring in memory before the file is touched.
     * A durability test with no failure to survive passes against the unfixed code and proves
     * nothing.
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
            val encryptOutputStream = FileOutputStream(encryptedFile)

            PgpHelper.encryptFile(encryptOutputStream, plainFile, pubKey, armor = true, withIntegrityCheck = true)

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

    fun verifyClearSignature(encryptedText: String, publicKeyPath: String): Outcome<Unit> {
        return catchingCancellable {
            val text = StringBuilder(encryptedText).append("\n").toString()

            if (PgpHelper.verifyClearSign(text.toByteArray(), publicKeyPath)) {
                Outcome.Success(Unit)
            } else {
                Outcome.Error("failed to verify clear signature", PgpFailure.SignVerifyFailure)
            }
        }.getOrElse {
            KLogger.e(it) { "failed to verify clear signature" }
            Outcome.Error("failed to verify clear signature", PgpFailure.SignVerifyFailure)
        }
    }

    fun verifyClearSignatureFile(filePath: String, publicKeyPath: String): Outcome<Unit> {
        return catchingCancellable {
            val file = File(filePath)
            // Verification is a read. It used to append a newline to the signed file first, which
            // grew the file by a byte on every check — cumulative damage to the very artifact whose
            // integrity was being confirmed.
            if (PgpHelper.verifyClearSign(file.readBytes(), publicKeyPath)) {
                Outcome.Success(Unit)
            } else {
                Outcome.Error("failed to verify clear signature", PgpFailure.SignVerifyFailure)
            }
        }.getOrElse {
            KLogger.e(it) { "failed to verify clear signature" }
            Outcome.Error("failed to verify clear signature", PgpFailure.SignVerifyFailure)
        }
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

    fun modifyUserId(keyPair: PgpKeyPair, userId: String, password: String, action: UserIdAction) {
        val secretKeyRing = getSecretKeyRing(keyPair.secretKey!!.path, password)
        val publicKeyRing = getPublicKeyRing(keyPair.publicKey.path)

        val secretKey = secretKeyRing.secretKey
        val publicKey = publicKeyRing.publicKey

        val newPublicKey = if (action != UserIdAction.REMOVE) {
            val pgpPrivateKey = unlocking {
                secretKey!!.extractPrivateKey(
                    JcePBESecretKeyDecryptorBuilder()
                        .setProvider(BouncyCastleRegistry.provider).build(password.toCharArray())
                )
            }

            val signerBuilder = JcaPGPContentSignerBuilder(publicKey.algorithm, HashAlgorithmTags.SHA256)
            val signatureGenerator = PGPSignatureGenerator(signerBuilder, publicKey)

            if (action == UserIdAction.REVOKE) {
                signatureGenerator.init(PGPSignature.CERTIFICATION_REVOCATION, pgpPrivateKey)
            } else {
                signatureGenerator.init(PGPSignature.POSITIVE_CERTIFICATION, pgpPrivateKey)
            }

            val updatedSignature = signatureGenerator.generateCertification(userId, publicKey)

            PGPPublicKey.addCertification(publicKey, userId, updatedSignature)
        } else {
            PGPPublicKey.removeCertification(publicKey, userId)
        }

        updateKeyRingsWithNewKey(
            newPublicKey = newPublicKey,
            secretKey = secretKey,
            publicKeyRing = publicKeyRing,
            secretKeyRing = secretKeyRing,
            publicKeyPath = keyPair.publicKey.path,
            secretKeyPath = keyPair.secretKey!!.path,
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
        val secretKeyRing = getSecretKeyRing(keyPair.secretKey!!.path, passphrase)
        val publicKeyRing = getPublicKeyRing(keyPair.publicKey.path)

        val secretKey = secretKeyRing.secretKey
        val publicKey = publicKeyRing.publicKey

        val algo = when (algorithm) {
            "RSA" -> RSA
            "DSA" -> DSA
            "ElGamal" -> ELGAMAL
            else -> RSA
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

        val provider = BcPGPDigestCalculatorProvider()
        // bcpg only supports SHA-1 for the secret-key checksum; the S2K digest is SHA-256.
        val sha1Calc = provider[HashAlgorithmTags.SHA1]

        val pgpPrivateKey = unlocking {
            secretKey!!.extractPrivateKey(
                BcPBESecretKeyDecryptorBuilder(provider).build(passphrase.toCharArray())
            )
        }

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

        val newPublicKeyRing = PGPPublicKeyRing.insertPublicKey(publicKeyRing, newSubKey.publicKey)
        val newSecretKeyRing = PGPSecretKeyRing.insertSecretKey(secretKeyRing, newSubKey)

        // Secret ring first, deliberately. Each write is durable on its own but the pair is not one
        // transaction, so a crash between them leaves one file newer than the other. Public-lagging
        // means a subkey exists privately and is not yet advertised; secret-lagging would advertise a
        // public subkey whose private half was never written, which is the unrecoverable direction.
        // The secret ring does embed its public packets, so the public file is reconstructible with
        // external tooling - but nothing in this app does that, and listing prefers the physical
        // public file when both exist.
        writeRing(keyPair.secretKey!!.path) { newSecretKeyRing.encode(it) }
        writeRing(keyPair.publicKey.path) { newPublicKeyRing.encode(it) }
    }

    fun removeSubkey(
        keyPair: PgpKeyPair,
        passphrase: String,
        subkeyId: String,
    ) {
        val secretKeyRing = getSecretKeyRing(keyPair.secretKey!!.path, passphrase)
        val publicKeyRing = getPublicKeyRing(keyPair.publicKey.path)

        val newPublicKeyRing = PGPPublicKeyRing(publicKeyRing.publicKeys.asSequence().filterNot {
            it.keyID.toString() == subkeyId
        }.toList())

        val newSecretKeyRing = PGPSecretKeyRing(secretKeyRing.secretKeys.asSequence().filterNot {
            it.keyID.toString() == subkeyId
        }.toList())

        // Secret ring first — see addSubKey.
        writeRing(keyPair.secretKey!!.path) { newSecretKeyRing.encode(it) }
        writeRing(keyPair.publicKey.path) { newPublicKeyRing.encode(it) }
    }

    fun revokeSubkey(
        keyPair: PgpKeyPair,
        passphrase: String,
        subkeyId: String,
    ) {
        val secretKeyRing = getSecretKeyRing(keyPair.secretKey!!.path, passphrase)
        val publicKeyRing = getPublicKeyRing(keyPair.publicKey.path)

        val secretKey = secretKeyRing.secretKey
        val publicKey = publicKeyRing.publicKey

        val subKeys = secretKeyRing.publicKeys.asSequence().toList().filter { !it.isMasterKey }
        val subKey = subKeys.find { it.keyID.toString() == subkeyId }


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
        val signature = signatureGenerator.generateCertification(publicKey, subKey)
        val newPublicKey = PGPPublicKey.addCertification(subKey, signature)

        updateKeyRingsWithNewKey(
            newPublicKey = newPublicKey,
            secretKey = secretKeyRing.getSecretKey(newPublicKey.keyID),
            publicKeyRing = publicKeyRing,
            secretKeyRing = secretKeyRing,
            publicKeyPath = keyPair.publicKey.path,
            secretKeyPath = keyPair.secretKey!!.path,
        )
    }

    fun changePassword(
        keyPair: PgpKeyPair,
        oldPassword: String,
        newPassword: String,
    ) {
        val secretKeyRing = getSecretKeyRing(keyPair.secretKey!!.path, oldPassword)

        val updatedKeys = mutableListOf<PGPSecretKey>()

        for (secretKey in secretKeyRing.secretKeys) {
            val oldKeyDecryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(oldPassword.toCharArray())
            val newPbe = PgpKeys.createSecretKeyEncryptor(newPassword.toCharArray())

            // An imported ring may protect a subkey with a passphrase of its own, which the
            // primary-key preflight in getSecretKeyRing never sees.
            val newSecretKey = unlocking {
                PGPSecretKey.copyWithNewPassword(
                    secretKey,
                    oldKeyDecryptor,
                    newPbe,
                )
            }
            updatedKeys.add(newSecretKey)
        }

        val updatedSecretKeyRing = PGPSecretKeyRing(updatedKeys)
        writeRing(keyPair.secretKey!!.path) { updatedSecretKeyRing.encode(it) }
    }

    private fun updateKeyRingsWithNewKey(
        newPublicKey: PGPPublicKey,
        secretKey: PGPSecretKey,
        publicKeyRing: PGPPublicKeyRing,
        secretKeyRing: PGPSecretKeyRing,
        publicKeyPath: String,
        secretKeyPath: String,
    ) {
        val newPublicKeyRing = PGPPublicKeyRing(publicKeyRing.publicKeys.asSequence().map {
            if (it.keyID == newPublicKey.keyID) newPublicKey else it
        }.toList())

        val newSecretKey = PGPSecretKey.replacePublicKey(secretKey, newPublicKey)
        val newSecretKeyRing = PGPSecretKeyRing(secretKeyRing.secretKeys.asSequence().map {
            if (it.keyID == newSecretKey.keyID) newSecretKey else it
        }.toList())

        // Secret ring first — see addSubKey.
        writeRing(secretKeyPath) { newSecretKeyRing.encode(it) }
        writeRing(publicKeyPath) { newPublicKeyRing.encode(it) }
    }

    /**
     * Publish one armored key ring durably.
     *
     * Every site used to open the live file with a truncating `FileOutputStream`, so a throw, a full
     * disk or a power cut part-way left a partial key ring where the only copy had been — and the
     * `close()` calls were not `use`-guarded either, so a throwing `encode` leaked the descriptor on
     * top of it.
     *
     * **The armored stream is closed inside the block, and that is not tidiness.**
     * `ArmoredOutputStream` emits its CRC and `-----END-----` footer on `close()`, not on `flush()`.
     * Close it after the fsync and the file is published complete-looking and unparseable — a corrupt
     * ring written durably, which is worse than the truncating write this replaces. `DurableFiles`
     * hands out a close-shielded stream precisely so this `use` cannot take the descriptor it still
     * has to sync.
     */
    private fun writeRing(path: String, encode: (ArmoredOutputStream) -> Unit) {
        durable.write(File(path)) { raw -> ArmoredOutputStream(raw).use { encode(it) } }
    }

    private companion object {
        const val NEWLINE: Byte = '\n'.code.toByte()
    }
}
