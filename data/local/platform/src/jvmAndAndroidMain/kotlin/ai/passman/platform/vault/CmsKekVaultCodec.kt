package ai.passman.platform.vault

import ai.passman.crypto.jca.BouncyCastleRegistry
import java.security.SecureRandom
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.cms.AuthEnvelopedData
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers
import org.bouncycastle.asn1.cms.ContentInfo
import org.bouncycastle.asn1.cms.GCMParameters
import org.bouncycastle.asn1.cms.KEKRecipientInfo
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.cms.CMSAlgorithm
import org.bouncycastle.cms.CMSAuthEnvelopedData
import org.bouncycastle.cms.CMSAuthEnvelopedDataGenerator
import org.bouncycastle.cms.CMSException
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder
import org.bouncycastle.cms.jcajce.JceKEKAuthEnvelopedRecipient
import org.bouncycastle.cms.jcajce.JceKEKRecipientInfoGenerator
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.io.InvalidCipherTextIOException
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.operator.OperatorException
import org.bouncycastle.operator.OutputAEADEncryptor

internal object CmsKekVaultCodec {
    private const val KEY_BYTES = 32
    private const val WRAPPED_KEY_BYTES = KEY_BYTES + 8
    private const val NONCE_BYTES = 12
    private const val TAG_BYTES = 16
    private val keyId = "passman-vault-v1".encodeToByteArray()
    private val hkdfInfo = "aes-256-wrap".encodeToByteArray()
    private val secureRandom = SecureRandom()

    sealed interface OpenResult

    class Opened(val plaintext: ByteArray) : OpenResult

    enum class Refused : OpenResult {
        Malformed,
        ContentType,
        RecipientCount,
        RecipientType,
        KeyWrapAlgorithm,
        WrappedKeyLength,
        ContentAlgorithm,
        NonceLength,
        TagLength,
        KeyUnwrapFailed,
        AuthenticationFailed,
        DecryptionFailed,
    }

    fun seal(plaintext: ByteArray, secret: String): ByteArray {
        val nonce = ByteArray(NONCE_BYTES).also { secureRandom.nextBytes(it) }
        val algorithm = AlgorithmIdentifier(CMSAlgorithm.AES256_GCM, GCMParameters(nonce, TAG_BYTES))
        val encryptor = JceCMSContentEncryptorBuilder(algorithm)
            .setProvider(BouncyCastleRegistry.provider)
            .build() as OutputAEADEncryptor
        val generator = CMSAuthEnvelopedDataGenerator()
        generator.addRecipientInfoGenerator(
            JceKEKRecipientInfoGenerator(keyId, deriveKek(secret)).setProvider(BouncyCastleRegistry.provider),
        )
        return generator.generate(CMSProcessableByteArray(plaintext), encryptor)
            .toASN1Structure().getEncoded(ASN1Encoding.DER)
    }

    fun open(ciphertext: ByteArray, secrets: List<String>): OpenResult {
        val recipient = try {
            val outer = ContentInfo.getInstance(ASN1Primitive.fromByteArray(ciphertext))
            if (outer.contentType != CMSObjectIdentifiers.authEnvelopedData) return Refused.ContentType
            val envelope = AuthEnvelopedData.getInstance(outer.content) ?: return Refused.Malformed
            validate(envelope)?.let { return it }

            CMSAuthEnvelopedData(ContentInfo(outer.contentType, envelope)).recipientInfos.recipients.single()
        } catch (_: Exception) {
            return Refused.Malformed
        }

        // The identifier is advisory. Only a successful unwrap selects the recovery secret.
        for (secret in secrets) {
            val key = JceKEKAuthEnvelopedRecipient(deriveKek(secret))
                .setProvider(BouncyCastleRegistry.provider)
                .setKeySizeValidation(true)
            try {
                return Opened(recipient.getContent(key))
            } catch (e: CMSException) {
                when (e.cause) {
                    is OperatorException -> continue
                    is InvalidCipherTextIOException -> return Refused.AuthenticationFailed
                    else -> return Refused.DecryptionFailed
                }
            }
        }
        return Refused.KeyUnwrapFailed
    }

    private fun validate(envelope: AuthEnvelopedData): Refused? {
        if (envelope.originatorInfo != null || envelope.authAttrs != null || envelope.unauthAttrs != null) {
            return Refused.Malformed
        }
        val recipients = envelope.recipientInfos
        if (recipients.size() != 1) return Refused.RecipientCount
        val recipient = recipients.getObjectAt(0) as? ASN1TaggedObject ?: return Refused.RecipientType
        if (!recipient.hasContextTag(2) || recipient.isExplicit) return Refused.RecipientType
        val kek = KEKRecipientInfo.getInstance(recipient, false)
        if (!kek.version.hasValue(4) || kek.kekid.date != null || kek.kekid.other != null) return Refused.Malformed
        if (kek.keyEncryptionAlgorithm != AlgorithmIdentifier(CMSAlgorithm.AES256_WRAP)) return Refused.KeyWrapAlgorithm
        if (kek.encryptedKey.octets.size != WRAPPED_KEY_BYTES) return Refused.WrappedKeyLength

        val content = envelope.authEncryptedContentInfo
        if (content.contentType != CMSObjectIdentifiers.data) return Refused.ContentType
        if (content.encryptedContent == null) return Refused.Malformed
        val algorithm = content.contentEncryptionAlgorithm
        if (algorithm.algorithm != CMSAlgorithm.AES256_GCM) return Refused.ContentAlgorithm
        val gcm = GCMParameters.getInstance(algorithm.parameters) ?: return Refused.Malformed
        if (gcm.nonce.size != NONCE_BYTES) return Refused.NonceLength
        if (gcm.icvLen != TAG_BYTES || envelope.mac.octets.size != TAG_BYTES) return Refused.TagLength
        return null
    }

    fun deriveKek(secret: String): SecretKeySpec {
        val ikm = secret.encodeToByteArray()
        val key = ByteArray(KEY_BYTES)
        try {
            val hkdf = HKDFBytesGenerator(SHA256Digest())
            hkdf.init(HKDFParameters(ikm, keyId, hkdfInfo))
            hkdf.generateBytes(key, 0, key.size)
            return SecretKeySpec(key, "AES")
        } finally {
            ikm.fill(0)
            key.fill(0)
        }
    }
}
