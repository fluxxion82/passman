package ai.passman.platform.vault

import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.crypto.keyring.KeyFileEnvelope
import ai.passman.crypto.keyring.KeyFilePurpose
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.keystore.LowPbePkcs12Writer
import ai.passman.keystore.Pkcs12Certificates
import java.io.File
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.util.Base64
import org.bouncycastle.cert.jcajce.JcaCertStore
import org.bouncycastle.cms.CMSAlgorithm
import org.bouncycastle.cms.CMSEnvelopedDataGenerator
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder

/** The 1.0.7 writer, independent of the current record and vault codecs. */
internal class LegacyVaultWriter(root: File, private val user: String) {
    private val profile = File(root, "keystore/$user").apply { mkdirs() }
    val record = File(profile, "portable-recovery.pmk")
    val p12 = File(profile, "$user.recovery.p12")
    val crt = File(profile, "$user.recovery.crt")
    private val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }.generateKeyPair()
    private val certificate = Pkcs12Certificates.selfSignedRsa(pair, "Passman portable recovery $user")

    fun install(version: Int, session: VaultSessionKey): String {
        val password = when (version) {
            1 -> "K5M75bFE9Vqapxvt_KiOv0_9k7tKEtQJ1-aNSkN0KpQ"
            2 -> List(23) { "abandon" }.plus("art").joinToString(" ")
            else -> error("unexpected record version")
        }
        val chars = password.toCharArray()
        try {
            val encoded = LowPbePkcs12Writer.encode("passmanRecovery", pair.private, listOf(certificate), chars)
            try {
                p12.writeBytes(encoded)
            } finally {
                encoded.fill(0)
            }
        } finally {
            chars.fill(0.toChar())
        }
        val pem = Base64.getMimeEncoder(64, "\n".encodeToByteArray()).encodeToString(certificate.encoded)
        crt.writeBytes("-----BEGIN CERTIFICATE-----\n$pem\n-----END CERTIFICATE-----\n".encodeToByteArray())
        val pin = MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
        val secret = password.encodeToByteArray()
        val bytes = ByteArray(2 + secret.size + pin.size)
        bytes[0] = version.toByte()
        bytes[1] = secret.size.toByte()
        secret.copyInto(bytes, 2)
        pin.copyInto(bytes, 2 + secret.size)
        try {
            record.writeBytes(KeyFileEnvelope.seal(bytes, KeyFilePurpose.RECOVERY_PASSWORD, session))
        } finally {
            bytes.fill(0)
            secret.fill(0)
        }
        return password
    }

    fun seal(plaintext: ByteArray): ByteArray {
        val signed = CMSSignedDataGenerator().run {
            val signer = JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BouncyCastleRegistry.provider)
                .build(pair.private)
            val digests = JcaDigestCalculatorProviderBuilder()
                .setProvider(BouncyCastleRegistry.provider)
                .build()
            addSignerInfoGenerator(JcaSignerInfoGeneratorBuilder(digests).build(signer, certificate))
            addCertificates(JcaCertStore(listOf(certificate)))
            generate(CMSProcessableByteArray(plaintext), true).encoded
        }
        try {
            return CMSEnvelopedDataGenerator().run {
                addRecipientInfoGenerator(
                    JceKeyTransRecipientInfoGenerator(certificate)
                        .setProvider(BouncyCastleRegistry.provider),
                )
                generate(
                    CMSProcessableByteArray(signed),
                    JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC)
                        .setProvider(BouncyCastleRegistry.provider)
                        .build(),
                ).encoded
            }
        } finally {
            signed.fill(0)
        }
    }
}
