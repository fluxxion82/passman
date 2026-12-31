package ai.passman.platform.vault

import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.platform.recovery.JvmPortableVaultRecovery
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers
import org.bouncycastle.asn1.cms.ContentInfo
import org.bouncycastle.cms.CMSEnvelopedData
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient

// Trailing garbage must not disguise a portable vault as an empty slot for provisioning.
internal fun vaultKind(ciphertext: ByteArray): VaultKind = try {
    val info = ASN1InputStream(ciphertext).use { ContentInfo.getInstance(it.readObject()) }
    when (info?.contentType) {
        CMSObjectIdentifiers.authEnvelopedData -> VaultKind.Current
        CMSObjectIdentifiers.envelopedData -> VaultKind.LegacyRsa
        else -> VaultKind.NotPortable
    }
} catch (_: Exception) {
    VaultKind.NotPortable
}

class JvmPortableCmsVaultFormat(
    private val recovery: JvmPortableVaultRecovery,
) : PortableVaultFormat {
    override fun kind(ciphertext: ByteArray): VaultKind = vaultKind(ciphertext)

    override fun prepareSeal(username: String, sessionKey: VaultSessionKey) {
        recovery.recordForSeal(username, sessionKey)
    }

    override fun onCurrentRead(username: String, sessionKey: VaultSessionKey) {
        recovery.existingRecordForSeal(username, sessionKey)
    }

    override fun seal(username: String, plaintext: ByteArray, sessionKey: VaultSessionKey): ByteArray {
        val record = recovery.recordForSeal(username, sessionKey)
        return CmsKekVaultCodec.seal(plaintext, record.secret)
    }

    override fun open(username: String, ciphertext: ByteArray, sessionKey: VaultSessionKey): ByteArray =
        when (kind(ciphertext)) {
            VaultKind.Current -> {
                val record = recovery.readRecord(username, sessionKey)
                val secrets = listOfNotNull(record.secret, record.legacySecret)
                when (val result = CmsKekVaultCodec.open(ciphertext, secrets)) {
                    is CmsKekVaultCodec.Opened -> result.plaintext
                    CmsKekVaultCodec.Refused.KeyUnwrapFailed -> throw NewerRecoveryRecordRequired()
                    else -> error("cannot open authenticated vault")
                }
            }
            VaultKind.LegacyRsa -> openLegacy(username, ciphertext, sessionKey)
            VaultKind.NotPortable -> error("unrecognized portable vault")
        }

    private fun openLegacy(username: String, ciphertext: ByteArray, sessionKey: VaultSessionKey): ByteArray {
        val material = recovery.open(username, sessionKey)
        val envelope = CMSEnvelopedData(ciphertext)
        val recipient = envelope.recipientInfos.recipients.singleOrNull()
            ?: throw IllegalArgumentException("portable vault must have exactly one recipient")
        val signedBytes = recipient.getContent(
            JceKeyTransEnvelopedRecipient(material.privateKey).setProvider(BouncyCastleRegistry.provider),
        )
        try {
            val signed = CMSSignedData(signedBytes)
            val signer = signed.signerInfos.signers.singleOrNull()
                ?: throw IllegalArgumentException("portable vault must have exactly one signer")
            // An expired pinned certificate must still work for an old backup.
            val verifier = JcaSimpleSignerInfoVerifierBuilder()
                .setProvider(BouncyCastleRegistry.provider)
                .build(material.certificate.publicKey)
            check(signer.verify(verifier)) { "portable vault signature did not verify" }
            return signed.signedContent?.content as? ByteArray
                ?: throw IllegalArgumentException("portable vault has detached or non-byte content")
        } finally {
            signedBytes.fill(0)
        }
    }
}
