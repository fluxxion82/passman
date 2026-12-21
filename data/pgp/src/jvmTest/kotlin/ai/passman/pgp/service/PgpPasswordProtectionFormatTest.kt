package ai.passman.pgp.service

import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.pgp.WrongPassphraseException
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpKeys
import ai.passman.pgp.utils.secretKeyPacketRanges
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.bouncycastle.bcpg.AEADAlgorithmTags
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.BCPGInputStream
import org.bouncycastle.bcpg.BCPGOutputStream
import org.bouncycastle.bcpg.PacketTags
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.bcpg.SecretKeyPacket
import org.bouncycastle.bcpg.SecretSubkeyPacket
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.bc.BcAEADSecretKeyEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider

/** Secret-key protection formats the passphrase rewrite may meet in an imported file. */
class PgpPasswordProtectionFormatTest {
    private val dir = Files.createTempDirectory("pgp-protection").toFile()
    private val fixtures = PgpMessageFixtures(dir)
    private val client = PgpClient()
    private val old = "old-password"
    private val unsafe = "Cannot change the passphrase safely. The key file was left unchanged."

    @AfterTest
    fun cleanup() {
        dir.deleteRecursively()
    }

    private enum class Protection(val usage: Int, val unlocks: Boolean) {
        SHA1_CFB(SecretKeyPacket.USAGE_SHA1, true),
        CHECKSUM_CFB(SecretKeyPacket.USAGE_CHECKSUM, true),
        UNPROTECTED(SecretKeyPacket.USAGE_NONE, true),
        AEAD(SecretKeyPacket.USAGE_AEAD, true),
        // RFC 4880 §3.7.2.1: any other usage octet is the cipher id itself, with an MD5 simple S2K.
        LEGACY_CIPHER_IN_USAGE(SymmetricKeyAlgorithmTags.AES_128, true),
        GNU_DIVERT_TO_CARD(SecretKeyPacket.USAGE_SHA1, false),
        GNU_NO_PRIVATE_KEY(SecretKeyPacket.USAGE_SHA1, false),
    }

    @Test
    fun `changing the passphrase refuses an AEAD-protected subkey before writing`() =
        assertRefused(Protection.AEAD)

    @Test
    fun `changing the passphrase refuses a subkey whose usage octet names the cipher`() =
        assertRefused(Protection.LEGACY_CIPHER_IN_USAGE)

    @Test
    fun `changing the passphrase refuses a divert-to-card stub before writing`() =
        assertRefused(Protection.GNU_DIVERT_TO_CARD)

    @Test
    fun `supported formats keep key material and only unsupported formats may refuse without writing`() {
        val supported = setOf(Protection.UNPROTECTED, Protection.SHA1_CFB, Protection.CHECKSUM_CFB)
        val problems = buildList {
            for (format in Protection.entries) {
                for (subkeyOnly in listOf(true, false)) {
                    val label = "$format${if (subkeyOnly) " subkey" else " every key"}"
                    val (file, selected) = protectedFile(format, subkeyOnly)
                    val before = file.readBytes()
                    val material = PgpKeys.loadSecretKeyRing(file.path).secretKeys.asSequence()
                        .map { key -> if (key.isPrivateKeyEmpty) null else runCatching { material(key, old) }.getOrNull() }
                        .toList()
                    val failure = runCatching { client.changePassword(selected, old, "new-password") }.exceptionOrNull()
                    if (failure != null) {
                        if (format in supported) add("$label: refused a supported format")
                        if (failure.message != unsafe) add("$label: refused with ${failure.javaClass.simpleName}")
                        if (!before.contentEquals(file.readBytes())) add("$label: refused after changing the file")
                        continue
                    }
                    val keys = runCatching { PgpKeys.loadSecretKeyRing(file.path).secretKeys.asSequence().toList() }
                        .getOrElse { add("$label: file unreadable after the change"); continue }
                    if (keys.size != material.size) add("$label: ${material.size - keys.size} key(s) unreadable after the change")
                    for ((key, expected) in keys.zip(material)) {
                        val changed = runCatching { material(key, "new-password") }.getOrNull()
                        if (expected == null || !expected.contentEquals(changed)) add("$label: key material changed")
                        if (runCatching { PgpKeys.getPrivateKey(key, old) }.isSuccess) add("$label: old passphrase still unlocks")
                    }
                }
            }
        }
        assertEquals(emptyList(), problems)
    }

    private fun assertRefused(format: Protection) {
        val (file, selected) = protectedFile(format, subkeyOnly = true)
        val before = file.readBytes()
        val failure = assertFailsWith<PGPException> { client.changePassword(selected, old, "new-password") }
        assertEquals(unsafe, failure.message)
        assertTrue(before.contentEquals(file.readBytes()), "$format refusal changed the key file")
    }

    /** An ordinary two-key ring with the subkey (or every key) rewritten into [format]. */
    private fun protectedFile(format: Protection, subkeyOnly: Boolean): Pair<File, PgpKeyPair> {
        val ring = fixtures.ring("Owner", password = old)
        val secret = PgpKeys.loadSecretKeyRing(ring.secretPath)
        val original = secret.encoded
        val ranges = secretKeyPacketRanges(original)
        val keys = secret.secretKeys.asSequence().toList()
        check(ranges.size == keys.size && keys.size == 2)
        val packets = ByteArrayOutputStream()
        var from = 0
        for ((range, key) in ranges.zip(keys)) {
            packets.write(original, from, range.first - from)
            packets.write(if (subkeyOnly && key.isMasterKey) original.copyOfRange(range.first, range.last + 1) else protect(key, format))
            from = range.last + 1
        }
        packets.write(original, from, original.size - from)
        val file = File(dir, "$format-$subkeyOnly.asc")
        file.outputStream().use { out -> ArmoredOutputStream(out).use { it.write(packets.toByteArray()) } }

        // Check the construction itself: BC reads the format, and the old passphrase unlocks it.
        val parsed = PgpKeys.loadSecretKeyRing(file.path).secretKeys.asSequence().toList()
        for ((before, after) in keys.zip(parsed)) {
            if (subkeyOnly && before.isMasterKey) continue
            assertEquals(format.usage, after.s2KUsage, "$format usage octet")
            if (format.unlocks) {
                assertTrue(material(before, old).contentEquals(material(after, old)), "$format changed the key material")
            }
        }
        if (format == Protection.GNU_DIVERT_TO_CARD) {
            // BC 1.87 reads the card serial number as an IV plus "secret" data, not as a stub.
            assertFalse(parsed.last().isPrivateKeyEmpty)
        }

        val fingerprint = ring.verified.primaryFingerprint
        val key = PgpKey(
            fileName = file.name, path = file.path, type = PgpKeyType.Secret, keyId = ring.certificate.publicKey.keyID,
            creationTime = 0, expirationTime = null, isRevoked = false, algorithm = "EDDSA", bitStrength = 256,
            userIds = emptyList(), fingerprint = fingerprint, isMaster = true, isSigningKey = true, isEncryptionKey = false,
        )
        return file to PgpKeyPair(publicKey = key.copy(type = PgpKeyType.Public, path = ring.publicPath), secretKey = key)
    }

    private fun decryptor(password: String) =
        BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(password.toCharArray())

    private fun material(key: PGPSecretKey, password: String): ByteArray =
        PgpKeys.getPrivateKey(key, password).privateKeyDataPacket.encoded

    private fun packetOf(key: PGPSecretKey): SecretKeyPacket =
        BCPGInputStream(key.encoded.inputStream()).readPacket() as SecretKeyPacket

    private fun unprotected(key: PGPSecretKey) = PGPSecretKey.copyWithNewPassword(key, decryptor(old), null)

    private fun protect(key: PGPSecretKey, format: Protection): ByteArray {
        val public = key.publicKey.publicKeyPacket
        return when (format) {
            Protection.SHA1_CFB -> packetOf(key).encoded
            Protection.UNPROTECTED -> packetOf(unprotected(key)).encoded
            // Without a checksum calculator BC protects a previously unprotected key with usage 255.
            Protection.CHECKSUM_CFB -> packetOf(
                PGPSecretKey.copyWithNewPassword(
                    unprotected(key), decryptor(old), PgpKeys.createSecretKeyEncryptor(old.toCharArray(), 0x60),
                ),
            ).encoded
            Protection.AEAD -> {
                val encryptor = BcAEADSecretKeyEncryptorBuilder(
                    AEADAlgorithmTags.OCB, SymmetricKeyAlgorithmTags.AES_256, S2K.Argon2Params(1, 1, 10, SecureRandom()),
                ).build(old.toCharArray(), public)
                packetOf(PGPSecretKey.copyWithNewPassword(key, decryptor(old), encryptor)).encoded
            }
            Protection.LEGACY_CIPHER_IN_USAGE -> {
                val cipherId = SymmetricKeyAlgorithmTags.AES_128
                val secret = decryptor(old).makeKeyFromPassPhrase(cipherId, null)
                val iv = ByteArray(16).also { SecureRandom().nextBytes(it) }
                val cipher = Cipher.getInstance("AES/CFB/NoPadding", PgpHelper.BOUNCY_PROVIDER)
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(secret, "AES"), IvParameterSpec(iv))
                val data = cipher.doFinal(packetOf(unprotected(key)).secretKeyData)
                if (key.isMasterKey) {
                    SecretKeyPacket(public, cipherId, cipherId, null, iv, data).encoded
                } else {
                    SecretSubkeyPacket(public, cipherId, cipherId, null, iv, data).encoded
                }
            }
            Protection.GNU_DIVERT_TO_CARD, Protection.GNU_NO_PRIVATE_KEY -> {
                val body = ByteArrayOutputStream()
                body.write(public.encodedContents)
                // Usage 254, NULL cipher, GNU extension S2K (type 101, SHA-1, "GNU", mode).
                body.write(byteArrayOf(254.toByte(), 0, 101, 2, 'G'.code.toByte(), 'N'.code.toByte(), 'U'.code.toByte()))
                if (format == Protection.GNU_DIVERT_TO_CARD) {
                    body.write(2)
                    body.write(16)
                    body.write(ByteArray(16) { (0xD2 + it).toByte() })
                } else {
                    body.write(1)
                }
                val tag = if (key.isMasterKey) PacketTags.SECRET_KEY else PacketTags.SECRET_SUBKEY
                val packet = ByteArrayOutputStream()
                BCPGOutputStream(packet, tag, body.size().toLong()).use { body.writeTo(it) }
                packet.toByteArray()
            }
        }
    }
}
