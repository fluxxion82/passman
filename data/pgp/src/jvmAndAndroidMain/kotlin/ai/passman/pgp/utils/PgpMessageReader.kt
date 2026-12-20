package ai.passman.pgp.utils

import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.pgp.NotEncryptedToKeyException
import ai.passman.pgp.UnprotectedMessageException
import ai.passman.pgp.UnsupportedMessageException
import ai.passman.pgp.UnsupportedMessageException.Reason.UNSUPPORTED_FORMAT
import ai.passman.pgp.utils.PgpHelper.BOUNCY_PROVIDER
import java.io.InputStream
import java.io.OutputStream
import org.bouncycastle.bcpg.BCPGInputStream
import org.bouncycastle.bcpg.PacketTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.bcpg.UnsupportedPacketVersionException
import org.bouncycastle.openpgp.*
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.jcajce.JcePBEDataDecryptorFactoryBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePublicKeyDataDecryptorFactoryBuilder
import org.bouncycastle.openpgp.operator.jcajce.JceSessionKeyDataDecryptorFactoryBuilder

private const val MAX_COMPRESSION_DEPTH = 2

internal class MessageSignatures(
    val onePass: List<PGPOnePassSignature>,
    val leading: List<PGPSignature>,
    val trailing: List<PGPSignature>,
    val lateOnePass: Boolean,
)

/** [out] must stay private until this returns. The integrity check covers even the last packet. */
internal fun readPgpMessage(
    input: InputStream,
    out: OutputStream,
    ring: PGPSecretKeyRing,
    passphrase: String,
    allowPbe: Boolean,
): MessageSignatures {
    BouncyCastleRegistry.ensureRegistered()
    val outer = PGPObjectFactory(PGPUtil.getDecoderStream(input), BcKeyFingerprintCalculator())
    var packet = outer.nextObject()
    while (packet is PGPMarker) packet = outer.nextObject()
    val entries = packet as? PGPEncryptedDataList ?: throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
    val entry = selectRecipient(entries, ring, allowPbe)
    if (!entry.isIntegrityProtected && !entry.isAEAD) throw UnprotectedMessageException()

    val session = when (entry) {
        is PGPPublicKeyEncryptedData -> {
            val key = PgpKeys.findSecretKey(ring, entry.keyIdentifier.keyId, passphrase)
                ?: throw NotEncryptedToKeyException()
            entry.getSessionKey(
                JcePublicKeyDataDecryptorFactoryBuilder()
                    .setProvider(BOUNCY_PROVIDER).build(key),
            )
        }
        is PGPPBEEncryptedData -> entry.getSessionKey(
            JcePBEDataDecryptorFactoryBuilder().setProvider(BOUNCY_PROVIDER).build(passphrase.toCharArray()),
        )
        else -> throw NotEncryptedToKeyException()
    }

    // BC can return the raw packet body for NULL, even when the packet advertises AEAD.
    if (session.algorithm == SymmetricKeyAlgorithmTags.NULL) throw UnprotectedMessageException()
    val decryptor = JceSessionKeyDataDecryptorFactoryBuilder().setProvider(BOUNCY_PROVIDER).build(session)
    val clear = when (entry) {
        is PGPPublicKeyEncryptedData -> entry.getDataStream(decryptor)
        is PGPPBEEncryptedData -> entry.getDataStream(decryptor)
        else -> throw NotEncryptedToKeyException()
    }
    val signatures = readPackets(clear, out)
    // The root factory has reached EOF, including the final AEAD tag. Only MDC needs verify().
    if (!entry.isAEAD && !entry.verify()) throw PGPException("Message failed integrity check")
    return signatures
}

private fun selectRecipient(entries: PGPEncryptedDataList, ring: PGPSecretKeyRing, allowPbe: Boolean): PGPEncryptedData {
    // The entries share one ciphertext stream. Opening even a wrong entry can consume it.
    var fallback: PGPPBEEncryptedData? = null
    for (entry in entries) {
        when (entry) {
            is PGPPublicKeyEncryptedData -> {
                val id = entry.keyIdentifier.keyId
                if (id != 0L && ring.getSecretKey(id)?.isPrivateKeyEmpty == false) return entry
            }
            is PGPPBEEncryptedData -> if (allowPbe && fallback == null) fallback = entry
        }
    }
    return fallback ?: throw NotEncryptedToKeyException()
}

private class PacketFactory(stream: InputStream) {
    private val input = BCPGInputStream.wrap(stream)
    private val factory = PGPObjectFactory(input, BcKeyFingerprintCalculator())

    fun next(): Any? = try {
        // PGPObjectFactory silently drops unsupported versions when grouping signatures. That
        // could turn two signatures into one or make a signed message appear unsigned.
        when (input.nextPacketTag()) {
            -1 -> null
            PacketTags.SIGNATURE -> PGPSignature(input)
            PacketTags.ONE_PASS_SIGNATURE -> PGPOnePassSignature(input)
            PacketTags.MARKER, PacketTags.COMPRESSED_DATA, PacketTags.LITERAL_DATA -> factory.nextObject()
            else -> throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        }
    } catch (_: UnsupportedPacketVersionException) {
        throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
    }
}

private fun readPackets(clear: InputStream, out: OutputStream): MessageSignatures {
    val factories = ArrayDeque<PacketFactory>()
    factories.addLast(PacketFactory(clear))
    val onePass = mutableListOf<PGPOnePassSignature>()
    val leading = mutableListOf<PGPSignature>()
    val trailing = mutableListOf<PGPSignature>()
    var lateOnePass = false
    var sawLiteral = false

    // A compressed packet can contain only the literal, leaving its signature in the parent.
    while (factories.isNotEmpty()) {
        when (val packet = factories.last().next()) {
            null -> factories.removeLast()
            is PGPMarker -> Unit
            is PGPCompressedData -> {
                if (factories.size > MAX_COMPRESSION_DEPTH) throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
                factories.addLast(PacketFactory(packet.dataStream))
            }
            is PGPOnePassSignature -> {
                if (sawLiteral) lateOnePass = true
                onePass.add(packet)
            }
            is PGPSignature -> if (sawLiteral) trailing.add(packet) else leading.add(packet)
            is PGPLiteralData -> {
                if (sawLiteral) throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
                sawLiteral = true
                packet.inputStream.copyTo(out)
            }
            else -> throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        }
    }
    if (!sawLiteral) throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
    return MessageSignatures(onePass, leading, trailing, lateOnePass)
}
