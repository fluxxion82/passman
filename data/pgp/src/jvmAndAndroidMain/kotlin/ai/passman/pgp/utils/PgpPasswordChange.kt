package ai.passman.pgp.utils

import ai.passman.pgp.WrongPassphraseException
import ai.passman.pgp.unlocking
import java.io.ByteArrayOutputStream
import kotlin.coroutines.cancellation.CancellationException
import org.bouncycastle.bcpg.ArmoredInputStream
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.bcpg.SecretKeyPacket
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPKeyRing
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider

private const val UNSAFE_EDIT = "Cannot change the passphrase safely. The key file was left unchanged."

/** Finish parsing, unlocking and encoding the entire edit before opening the atomic writer. */
internal fun changeSecretKeyPassword(
    original: ByteArray,
    fingerprint: String,
    oldPassword: String,
    newPassword: String,
): ByteArray = try {
    val armor = if (original.first() < 0) null else KeyArmor(original)
    val packets = armor?.decode() ?: original
    val rings = JcaPGPObjectFactory(packets).asSequence().filterIsInstance<PGPKeyRing>().toList()
    val secrets = rings.filterIsInstance<PGPSecretKeyRing>()
    // Legacy single-ring callers may omit the fingerprint. Never infer it in a collection.
    val selected = if (fingerprint.isEmpty()) {
        rings.single() as PGPSecretKeyRing
    } else {
        secrets.single { ring ->
            ring.publicKey.fingerprint.toHexString().equals(fingerprint, ignoreCase = true)
        }
    }

    // BC can skip packets. Match every parsed secret key to an original packet before
    // replacing anything, and copy all intervening bytes (even trust packets) verbatim.
    val ranges = secretKeyPacketRanges(packets)
    require(ranges.size == secrets.sumOf { it.size() })
    val offset = secrets.takeWhile { it !== selected }.sumOf { it.size() }
    val output = ByteArrayOutputStream()
    val decryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(oldPassword.toCharArray())
    val material = mutableListOf<ByteArray>()
    var from = 0
    for ((index, key) in selected.secretKeys.withIndex()) {
        val range = ranges[offset + index]
        require(!key.isPrivateKeyEmpty && key.hasReproducibleProtection())
        require(secretPacketBodyMatches(packets, range, key.encoded))
        material += unlocking { key.extractPrivateKey(decryptor) }.privateKeyDataPacket.encoded
        val encryptor = PgpKeys.createSecretKeyEncryptor(newPassword.toCharArray())
        val encoded = unlocking { PGPSecretKey.copyWithNewPassword(key, decryptor, encryptor) }.encoded
        val replacement = secretKeyPacketRanges(encoded).single()
        output.write(packets, from, range.first - from)
        output.write(encoded, replacement.first, replacement.last + 1 - replacement.first)
        from = range.last + 1
    }
    output.write(packets, from, packets.size - from)
    val updated = output.toByteArray()

    // Read back what would be written: every replaced key must parse and unlock with the new
    // passphrase to the material the old one unlocked. Not through `unlocking`: a failure here
    // is a bad rewrite, not a mistyped passphrase.
    val rewritten = JcaPGPObjectFactory(updated).asSequence().filterIsInstance<PGPSecretKeyRing>().toList()
    require(rewritten.size == secrets.size)
    val check = rewritten[secrets.indexOf(selected)]
    require(check.publicKey.hasFingerprint(selected.publicKey.fingerprint) && check.size() == material.size)
    val newDecryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(newPassword.toCharArray())
    for ((key, before) in check.secretKeys.asSequence().zip(material.asSequence())) {
        require(key.extractPrivateKey(newDecryptor).privateKeyDataPacket.encoded.contentEquals(before))
    }
    if (armor == null) updated else armor.encode(updated).also {
        require(KeyArmor(it).decode().contentEquals(updated))
    }
} catch (e: WrongPassphraseException) {
    throw e
} catch (e: CancellationException) {
    throw e
} catch (_: Exception) {
    throw PGPException(UNSAFE_EDIT)
}

/**
 * BC's copyWithNewPassword keeps a v4 key's usage octet and writes the S2K and CFB data of our
 * encryptor. That is a valid packet only when the original was unprotected or used CFB with an
 * explicit S2K. AEAD (253), a cipher id in the usage octet, a NULL cipher and GNU extension S2Ks
 * (dummy and divert-to-card stubs) would come out unreadable or as different key material.
 */
private fun PGPSecretKey.hasReproducibleProtection(): Boolean {
    if (publicKey.version != PublicKeyPacket.VERSION_4) return false
    return when (s2KUsage) {
        SecretKeyPacket.USAGE_NONE -> true
        SecretKeyPacket.USAGE_SHA1, SecretKeyPacket.USAGE_CHECKSUM ->
            keyEncryptionAlgorithm != SymmetricKeyAlgorithmTags.NULL &&
                s2K?.type in setOf(S2K.SIMPLE, S2K.SALTED, S2K.SALTED_AND_ITERATED)
        else -> false
    }
}

/** Preserve the preamble, armor headers, line endings, checksum policy and footer. */
internal class KeyArmor(private val original: ByteArray) {
    // ISO-8859-1 gives one character per byte. The first dashed line must itself be the key header.
    private val source = original.toString(Charsets.ISO_8859_1)
    // A line starts at the file's first byte or after a line feed; a regex `^` would also accept
    // U+0085 and friends, which the armor reader does not treat as a line break.
    private val start =
        if (source.startsWith("-----")) 0 else source.indexOf("\n-----").also { require(it >= 0) } + 1
    private val text = source.substring(start)
    private val newline = if (text.substringBefore('\n').endsWith('\r')) "\r\n" else "\n"
    private val header = text.substringBefore(newline)
    private val footer = header.replace("BEGIN", "END")
    private val prefix = text.substringBefore(newline + newline) + newline + newline
    private val suffix = text.substring(text.indexOf(footer))

    fun decode(): ByteArray {
        val preamble = source.take(start)
        require(preamble.none { it < ' ' && it !in "\t\r\n" })
        // Bouncy Castle starts a header at any line that begins with a dash.
        require(preamble.indices.none { preamble[it] == '-' && (it == 0 || preamble[it - 1] in "\r\n") })
        require(header == "-----BEGIN PGP PRIVATE KEY BLOCK-----" || header == "-----BEGIN PGP PUBLIC KEY BLOCK-----")
        require(suffix.removePrefix(footer).all { it in " \t\r\n" })
        val bodyEnd = text.length - suffix.length
        require(prefix.length < bodyEnd && text.indexOf('-', prefix.length) == bodyEnd)
        val input = original.inputStream(start, original.size - start)
        val decoded = ArmoredInputStream(input).use { it.readBytes() }
        // BC stops at the first armor boundary, including a malformed or mismatched footer.
        require(input.available() <= suffix.length - footer.length)
        return decoded
    }

    fun encode(packets: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream.builder().clearHeaders().enableCRC(text.contains("\n=")).build(out).use {
            it.write(packets)
        }
        val body = out.toString("US-ASCII").replace("\r\n", "\n")
            .substringAfter("\n\n").substringBefore("-----END").replace("\n", newline)
        return original.copyOfRange(0, start) + (prefix + body + suffix).toByteArray(Charsets.ISO_8859_1)
    }
}
