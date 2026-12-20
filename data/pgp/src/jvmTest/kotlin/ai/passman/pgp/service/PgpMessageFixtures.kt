package ai.passman.pgp.service

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.keys.model.EDDSA
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpKeys
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream
import java.util.Date
import kotlin.test.assertIs
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.CompressionAlgorithmTags
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPCompressedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePublicKeyKeyEncryptionMethodGenerator

internal class PgpMessageFixtures(private val directory: File) {
    val client = PgpClient()
    val recipient by lazy { ring("Recipient") }
    val sender by lazy { ring("Sender") }
    val other by lazy { ring("Other") }

    class Ring(
        val publicPath: String,
        val secretPath: String,
        val password: String,
        val certificate: PGPPublicKeyRing,
        val signingKey: PGPSecretKey,
    ) {
        val signingId = signingKey.keyID
        val candidate = PgpHelper.SignerCandidate(certificate, certificate.getPublicKey(signingId))
        val verified = PgpSignatureStatus.Verified(
            certificate.publicKey.fingerprint.joinToString("") { "%02X".format(it) },
            signingId,
            certificate.publicKey.userIDs.next(),
        )
    }

    fun ring(name: String, signingSubkey: Boolean = false): Ring {
        val password = "$name-password"
        val generator = PgpKeys.createPgpKeyRingGenerator(
            userId = "$name <$name@example.com>",
            algorithm = EDDSA,
            length = 256,
            expirationInSeconds = 0,
            password = password,
            s2kCount = 0x60,
        )
        val subkey = if (signingSubkey) PgpKeys.createKeyPair(256, EDDSA) else null
        if (subkey != null) {
            val flags = PGPSignatureSubpacketGenerator().apply { setKeyFlags(true, KeyFlags.SIGN_DATA) }
            // The fourth argument makes BC embed the subkey's own primary-key binding signature.
            generator.addSubKey(subkey, flags.generate(), null, signerBuilder(subkey.publicKey))
        }
        val certificate = generator.generatePublicKeyRing()
        val secret = generator.generateSecretKeyRing()
        val publicPath = File(directory, "$name-public.asc").absolutePath
        val secretPath = File(directory, "$name-secret.asc").absolutePath
        PgpKeys.savePublicKeyRingToFile(certificate, publicPath)
        PgpKeys.saveSecretKeyRingToFile(secret, secretPath)
        val signingKey = if (subkey == null) secret.secretKey else secret.getSecretKey(subkey.keyID)
        return Ring(publicPath, secretPath, password, certificate, signingKey)
    }

    fun withoutBinding(ring: Ring): String {
        val key = ring.candidate.key
        val binding = key.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().single()
        val stripped = PGPPublicKey.removeCertification(key, binding)
        val certificate = PGPPublicKeyRing.insertPublicKey(ring.certificate, stripped)
        val path = File(directory, "unbound.asc").absolutePath
        PgpKeys.savePublicKeyRingToFile(certificate, path)
        // A missing key would make a lookup failure pass without exercising the binding check.
        val reloaded = checkNotNull(client.getPublicKeyRing(path).getPublicKey(ring.signingId))
        check(!reloaded.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).hasNext())
        return path
    }

    fun signed(text: String): String =
        assertIs<Outcome.Success<String>>(
            client.signAndEncrypt(text, recipient.publicPath, sender.secretPath, sender.password),
        ).value

    fun unsigned(text: String): String =
        assertIs<Outcome.Success<String>>(client.encryptPgpMessage(text, recipient.publicPath)).value

    enum class Layout { ONE_PASS, BZIP2, LEADING_SIGNATURE, COMPRESSED_LITERAL }

    fun message(
        text: String,
        recipients: List<Ring> = listOf(recipient),
        signers: List<Ring> = listOf(sender),
        layout: Layout = Layout.ONE_PASS,
        signatureType: Int = PGPSignature.BINARY_DOCUMENT,
        signedText: String = text,
        integrity: Boolean = true,
    ): String {
        val signatures = signers.map { ring ->
            val key = ring.signingKey
            PGPSignatureGenerator(signerBuilder(key.publicKey), key.publicKey).apply {
                init(signatureType, PgpKeys.getPrivateKey(key, ring.password))
            }
        }
        val bytes = text.encodeToByteArray()
        fun literal(out: OutputStream) {
            PGPLiteralDataGenerator().open(out, PGPLiteralData.BINARY, "message", bytes.size.toLong(), Date()).use {
                it.write(bytes)
            }
        }
        fun packets(out: OutputStream) {
            if (layout == Layout.LEADING_SIGNATURE) {
                val signature = signatures.single()
                signature.update(signedText.encodeToByteArray())
                signature.generate().encode(out)
                literal(out)
                return
            }

            signatures.forEachIndexed { index, signature ->
                signature.generateOnePassVersion(index < signatures.lastIndex).encode(out)
            }
            if (layout == Layout.COMPRESSED_LITERAL) {
                // The unbuffered overload emits an indeterminate length, swallowing the trailing packet.
                PGPCompressedDataGenerator(CompressionAlgorithmTags.ZIP).open(out, ByteArray(4096)).use(::literal)
            } else {
                literal(out)
            }
            for (signature in signatures.asReversed()) {
                signature.update(signedText.encodeToByteArray())
                signature.generate().encode(out)
            }
        }

        val encryption = PGPEncryptedDataGenerator(
            JcePGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256)
                .setWithIntegrityPacket(integrity)
                .setProvider(PgpHelper.BOUNCY_PROVIDER),
        )
        for (ring in recipients) {
            val key = PgpKeys.readPublicKey(ring.publicPath)
            encryption.addMethod(JcePublicKeyKeyEncryptionMethodGenerator(key).setProvider(PgpHelper.BOUNCY_PROVIDER))
        }
        val result = ByteArrayOutputStream()
        ArmoredOutputStream(result).use { armor ->
            encryption.open(armor, ByteArray(4096)).use { encrypted ->
                if (layout == Layout.BZIP2) {
                    PGPCompressedDataGenerator(CompressionAlgorithmTags.BZIP2).open(encrypted, ByteArray(4096)).use(::packets)
                } else {
                    packets(encrypted)
                }
            }
        }
        return result.toByteArray().decodeToString()
    }

    fun tampered(armored: String): String {
        // Leave the session key and armor checksum valid so the failure is inside the encrypted container.
        val bytes = PGPUtil.getDecoderStream(armored.byteInputStream()).use { it.readBytes() }
        bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
        val result = ByteArrayOutputStream()
        ArmoredOutputStream(result).use { it.write(bytes) }
        return result.toByteArray().decodeToString()
    }

    private fun signerBuilder(key: PGPPublicKey) =
        JcaPGPContentSignerBuilder(key.algorithm, HashAlgorithmTags.SHA512).setProvider(PgpHelper.BOUNCY_PROVIDER)
}
