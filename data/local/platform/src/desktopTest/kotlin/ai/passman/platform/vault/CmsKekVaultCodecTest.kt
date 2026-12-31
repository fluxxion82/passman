package ai.passman.platform.vault

import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.platform.vault.CmsKekVaultCodec.Opened
import ai.passman.platform.vault.CmsKekVaultCodec.Refused
import java.security.KeyPairGenerator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1GeneralizedTime
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.BERSequence
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.cms.AuthEnvelopedData
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers
import org.bouncycastle.asn1.cms.ContentInfo
import org.bouncycastle.asn1.cms.EncryptedContentInfo
import org.bouncycastle.asn1.cms.GCMParameters
import org.bouncycastle.asn1.cms.KEKIdentifier
import org.bouncycastle.asn1.cms.KEKRecipientInfo
import org.bouncycastle.asn1.cms.OriginatorInfo
import org.bouncycastle.asn1.cms.RecipientInfo
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.cms.CMSAlgorithm
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator
import org.bouncycastle.operator.GenericKey
import org.bouncycastle.util.encoders.Hex

class CmsKekVaultCodecTest {
    private val phrase = List(23) { "abandon" }.plus("art").joinToString(" ")
    private val password = "K5M75bFE9Vqapxvt_KiOv0_9k7tKEtQJ1-aNSkN0KpQ"
    private val json = """[{"entryName":"example"}]""".encodeToByteArray()

    // OpenSSL 4.1.0 cms -encrypt -binary -aes-256-gcm with the phrase vector's KEK.
    private val frozen = assertNotNull(javaClass.getResourceAsStream("/vault/openssl-aes256-gcm.der"))
        .use { it.readBytes() }
    private val original = AuthEnvelopedData.getInstance(ContentInfo.getInstance(frozen).content)
    private val content = original.authEncryptedContentInfo
    private val kek = recipient(original)

    @Test
    fun derivesBothRecoveryKeys() {
        assertKek(phrase, "6b22c4ae96bb54a6fa15690b840889e42a47deaf80761a2cc241c1f040d7d458")
        assertKek(password, "225684b113d28eb829245fe114efe33fba06c5f62dcdd9a66c4c0745a2fc8bf2")
    }

    @Test
    fun roundTripsJsonAndEmptyVault() {
        for (plaintext in listOf(json, ByteArray(0))) {
            val sealed = CmsKekVaultCodec.seal(plaintext, password)
            assertOpens(sealed, listOf(password), plaintext)
        }
    }

    @Test
    fun sealsAsDerWithOneKekRecipientAndFreshContentKeyAndNonce() {
        fun seal(): AuthEnvelopedData {
            val bytes = CmsKekVaultCodec.seal(json, phrase)
            val info = ContentInfo.getInstance(bytes)
            assertContentEquals(bytes, info.getEncoded(ASN1Encoding.DER))
            assertEquals(CMSObjectIdentifiers.authEnvelopedData, info.contentType)
            val envelope = AuthEnvelopedData.getInstance(info.content)
            assertEquals(1, envelope.recipientInfos.size())
            val key = recipient(envelope)
            assertContentEquals("passman-vault-v1".encodeToByteArray(), key.kekid.keyIdentifier.octets)
            assertEquals(AlgorithmIdentifier(CMSAlgorithm.AES256_WRAP), key.keyEncryptionAlgorithm)
            assertEquals(40, key.encryptedKey.octets.size)
            val encrypted = envelope.authEncryptedContentInfo
            assertEquals(CMSObjectIdentifiers.data, encrypted.contentType)
            assertEquals(CMSAlgorithm.AES256_GCM, encrypted.contentEncryptionAlgorithm.algorithm)
            assertEquals(12, parameters(envelope).nonce.size)
            assertEquals(16, parameters(envelope).icvLen)
            assertEquals(16, envelope.mac.octets.size)
            assertNull(envelope.originatorInfo)
            assertNull(envelope.authAttrs)
            assertNull(envelope.unauthAttrs)
            return envelope
        }

        val first = seal()
        val second = seal()
        assertFalse(recipient(first).encryptedKey.octets.contentEquals(recipient(second).encryptedKey.octets))
        assertFalse(parameters(first).nonce.contentEquals(parameters(second).nonce))
    }

    @Test
    fun opensFrozenOpenSslVault() {
        assertOpens(frozen, listOf(phrase), json)
    }

    @Test
    fun triesTheNextSecretRegardlessOfKeyIdentifier() {
        val otherId = KEKIdentifier("other".encodeToByteArray(), null, null)
        val key = KEKRecipientInfo(otherId, kek.keyEncryptionAlgorithm, kek.encryptedKey)
        assertOpens(envelope(recipients = recipients(key)), listOf(password, phrase), json)
    }

    @Test
    fun changedByteFailsAuthentication() {
        val changed = frozen.copyOf()
        changed[changed.lastIndex] = (changed.last().toInt() xor 1).toByte()
        assertRefused(Refused.AuthenticationFailed, changed)
    }

    @Test
    fun wrongSecretFailsKeyUnwrapWithoutTrimming() {
        assertEquals(Refused.KeyUnwrapFailed, CmsKekVaultCodec.open(frozen, listOf(password, " $phrase")))
    }

    @Test
    fun refusesRsaRecipient() {
        val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }.generateKeyPair()
        val recipient = JceKeyTransRecipientInfoGenerator(byteArrayOf(1), rsa.public)
            .setProvider(BouncyCastleRegistry.provider)
            .generate(GenericKey(content.contentEncryptionAlgorithm, ByteArray(32)))
        assertRefused(Refused.RecipientType, envelope(recipients = DERSet(recipient)))
    }

    @Test
    fun refusesSecondRecipientEvenWhenTheFirstCanOpenIt() {
        val first = original.recipientInfos.getObjectAt(0)
        assertRefused(Refused.RecipientCount, envelope(recipients = DERSet(arrayOf(first, first))))
    }

    @Test
    fun refusesExplicitKekTagWrongVersionAndExtraIdentifierFields() {
        val explicit = DERTaggedObject(true, 2, kek)
        assertRefused(Refused.RecipientType, envelope(recipients = DERSet(explicit)))

        val fields = ASN1Sequence.getInstance(kek.toASN1Primitive()).toArray()
        fields[0] = ASN1Integer(3)
        val wrongVersion = DERTaggedObject(false, 2, DERSequence(fields))
        assertRefused(Refused.Malformed, envelope(recipients = DERSet(wrongVersion)))

        val dated = KEKIdentifier(kek.kekid.keyIdentifier.octets, ASN1GeneralizedTime("20261230000000Z"), null)
        val key = KEKRecipientInfo(dated, kek.keyEncryptionAlgorithm, kek.encryptedKey)
        assertRefused(Refused.Malformed, envelope(recipients = recipients(key)))
    }

    @Test
    fun refusesTwelveByteTagAndMismatchedTagLengths() {
        val shortTag = DEROctetString(original.mac.octets.copyOf(12))
        val gcm = GCMParameters(parameters(original).nonce, 12)
        val shortIcv = encryptedWith(AlgorithmIdentifier(CMSAlgorithm.AES256_GCM, gcm))
        assertRefused(Refused.TagLength, envelope(encrypted = shortIcv, mac = shortTag))
        assertRefused(Refused.TagLength, envelope(encrypted = shortIcv))
        assertRefused(Refused.TagLength, envelope(mac = shortTag))
    }

    @Test
    fun refusesCbcContent() {
        val cbc = AlgorithmIdentifier(CMSAlgorithm.AES256_CBC, DEROctetString(ByteArray(16)))
        assertRefused(Refused.ContentAlgorithm, envelope(encrypted = encryptedWith(cbc)))
    }

    @Test
    fun refusesWrongNonceLengthAndMissingGcmParameters() {
        val gcm = AlgorithmIdentifier(CMSAlgorithm.AES256_GCM, GCMParameters(ByteArray(16), 16))
        assertRefused(Refused.NonceLength, envelope(encrypted = encryptedWith(gcm)))
        val missing = AlgorithmIdentifier(CMSAlgorithm.AES256_GCM)
        assertRefused(Refused.Malformed, envelope(encrypted = encryptedWith(missing)))
    }

    @Test
    fun refusesOtherWrapAlgorithmsParametersAndKeySizes() {
        val algorithms = listOf(
            AlgorithmIdentifier(CMSAlgorithm.AES128_WRAP),
            AlgorithmIdentifier(CMSAlgorithm.AES256_WRAP, DERNull.INSTANCE),
        )
        for (algorithm in algorithms) {
            val key = KEKRecipientInfo(kek.kekid, algorithm, kek.encryptedKey)
            assertRefused(Refused.KeyWrapAlgorithm, envelope(recipients = recipients(key)))
        }
        val shortKey = KEKRecipientInfo(kek.kekid, kek.keyEncryptionAlgorithm, DEROctetString(ByteArray(24)))
        assertRefused(Refused.WrappedKeyLength, envelope(recipients = recipients(shortKey)))
    }

    @Test
    fun refusesWrongOuterTypeDetachedContentAndExtraFields() {
        val wrongType = ContentInfo(CMSObjectIdentifiers.envelopedData, original)
        assertRefused(Refused.ContentType, wrongType.getEncoded(ASN1Encoding.DER))
        val detached = EncryptedContentInfo(content.contentType, content.contentEncryptionAlgorithm, null)
        assertRefused(Refused.Malformed, envelope(encrypted = detached))
        assertRefused(Refused.Malformed, envelope(originator = OriginatorInfo(null, null)))
        assertRefused(Refused.Malformed, envelope(authAttrs = DERSet()))
        assertRefused(Refused.Malformed, envelope(unauthAttrs = DERSet()))
    }

    @Test
    fun opensAnIndefiniteLengthEncodingOfTheSameEnvelope() {
        val ber = BERSequence(ASN1Sequence.getInstance(frozen).toArray()).encoded
        assertFalse(ber.contentEquals(frozen))

        assertOpens(ber, listOf(phrase), json)
    }

    @Test
    fun refusesTruncationTrailingDataAndGarbage() {
        assertRefused(Refused.Malformed, frozen.copyOf(frozen.lastIndex))
        assertRefused(Refused.Malformed, frozen + byteArrayOf(0))
        assertRefused(Refused.Malformed, ByteArray(0))
        assertRefused(Refused.Malformed, json)
    }

    private fun assertKek(secret: String, hex: String) {
        val actual = CmsKekVaultCodec.deriveKek(secret).encoded
        try {
            assertContentEquals(Hex.decode(hex), actual)
        } finally {
            actual.fill(0)
        }
    }

    private fun assertOpens(bytes: ByteArray, secrets: List<String>, expected: ByteArray) {
        val opened = assertIs<Opened>(CmsKekVaultCodec.open(bytes, secrets))
        try {
            assertContentEquals(expected, opened.plaintext)
        } finally {
            opened.plaintext.fill(0)
        }
    }

    private fun assertRefused(reason: Refused, bytes: ByteArray) {
        assertEquals(reason, CmsKekVaultCodec.open(bytes, listOf(phrase)))
    }

    private fun recipient(envelope: AuthEnvelopedData): KEKRecipientInfo =
        assertIs<KEKRecipientInfo>(RecipientInfo.getInstance(envelope.recipientInfos.getObjectAt(0)).info)

    private fun parameters(envelope: AuthEnvelopedData): GCMParameters =
        GCMParameters.getInstance(envelope.authEncryptedContentInfo.contentEncryptionAlgorithm.parameters)

    private fun recipients(key: KEKRecipientInfo) = DERSet(RecipientInfo(key))

    private fun encryptedWith(algorithm: AlgorithmIdentifier) =
        EncryptedContentInfo(content.contentType, algorithm, content.encryptedContent)

    private fun envelope(
        recipients: ASN1Set = original.recipientInfos,
        encrypted: EncryptedContentInfo = content,
        mac: ASN1OctetString = original.mac,
        originator: OriginatorInfo? = null,
        authAttrs: ASN1Set? = null,
        unauthAttrs: ASN1Set? = null,
    ): ByteArray {
        val data = AuthEnvelopedData(originator, recipients, encrypted, authAttrs, mac, unauthAttrs)
        return ContentInfo(CMSObjectIdentifiers.authEnvelopedData, data).getEncoded(ASN1Encoding.DER)
    }
}
