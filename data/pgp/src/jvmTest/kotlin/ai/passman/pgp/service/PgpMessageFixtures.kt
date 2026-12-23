package ai.passman.pgp.service

import ai.passman.pgp.singleKeyRef
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.keys.model.ECDH
import ai.passman.keys.model.EDDSA
import ai.passman.keys.model.RSA
import ai.passman.pgp.utils.PgpHelper
import ai.passman.pgp.utils.PgpKeys
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import kotlin.test.assertIs
import org.bouncycastle.bcpg.AEADAlgorithmTags
import org.bouncycastle.bcpg.AEADEncDataPacket
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.BCPGOutputStream
import org.bouncycastle.bcpg.CompressionAlgorithmTags
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PacketTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.IssuerFingerprint
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPCompressedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPKeyPair
import org.bouncycastle.openpgp.PGPKeyRingGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair
import org.bouncycastle.openpgp.operator.jcajce.JcePGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePublicKeyDataDecryptorFactoryBuilder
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

    fun ring(
        name: String,
        signingSubkey: Boolean = false,
        backSignature: Boolean = true,
        subkeyLifetimeSeconds: Long = 0,
        password: String = "$name-password",
        extraEncryptionSubkey: Boolean = false,
    ): Ring {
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
            val flags = PGPSignatureSubpacketGenerator().apply {
                setKeyFlags(true, KeyFlags.SIGN_DATA)
                if (subkeyLifetimeSeconds > 0) setKeyExpirationTime(false, subkeyLifetimeSeconds)
            }
            // Without the fourth argument BC still signs the binding with the primary.
            if (backSignature) {
                generator.addSubKey(subkey, flags.generate(), null, signerBuilder(subkey.publicKey))
            } else {
                generator.addSubKey(subkey, flags.generate(), null)
            }
        }
        if (extraEncryptionSubkey) {
            generator.addSubKey(PgpKeys.createKeyPair(256, ECDH), keyFlags(KeyFlags.ENCRYPT_COMMS), null)
        }
        return saveRing(name, password, generator, subkey?.keyID)
    }

    fun rsaRing(name: String): Ring {
        val password = "$name-password"
        // Keep distinct identities for sender and recipient, and parse fresh copies for each test.
        val (publicBytes, secretBytes) = rsaRings.computeIfAbsent(name) {
            val generator = PgpKeys.createPgpKeyRingGenerator(
                userId = "$name <${name.lowercase()}@example.com>",
                algorithm = RSA,
                length = 3072,
                expirationInSeconds = 0,
                password = password,
                s2kCount = 0x60,
            )
            generator.generatePublicKeyRing().encoded to generator.generateSecretKeyRing().encoded
        }
        val certificate = PGPPublicKeyRing(publicBytes, BcKeyFingerprintCalculator())
        val secret = PGPSecretKeyRing(secretBytes, BcKeyFingerprintCalculator())
        val signingSubkey = certificate.publicKeys.asSequence().single { key ->
            !key.isMasterKey && key.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().any { binding ->
                val flags = binding.hashedSubPackets?.keyFlags ?: 0
                flags and KeyFlags.SIGN_DATA != 0 && verifiesBinding(binding, certificate.publicKey, key)
            }
        }
        return saveRing(name, password, certificate, secret, signingSubkey.keyID)
    }

    fun rsaRingWithUsage(
        password: String,
        primaryFlags: Int?,
        subkeyFlags: Int,
        unhashedPrimaryFlags: Int? = null,
        backSignature: Boolean = true,
    ): PGPKeyRingGenerator {
        val primary = rsaPrimary
        val subkey = rsaSubkey
        val generator = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION, primary, "Sender <sender@example.com>",
            BcPGPDigestCalculatorProvider()[HashAlgorithmTags.SHA1],
            primaryFlags?.let(::keyFlags), unhashedPrimaryFlags?.let(::keyFlags),
            signerBuilder(primary.publicKey), PgpKeys.createSecretKeyEncryptor(password.toCharArray(), 0x60),
        )
        if (backSignature && subkeyFlags and KeyFlags.SIGN_DATA != 0) {
            generator.addSubKey(subkey, keyFlags(subkeyFlags), null, signerBuilder(subkey.publicKey))
        } else {
            generator.addSubKey(subkey, keyFlags(subkeyFlags), null)
        }
        return generator
    }

    private fun keyFlags(flags: Int) =
        PGPSignatureSubpacketGenerator().apply { setKeyFlags(true, flags) }.generate()

    fun verifiesBinding(binding: PGPSignature, primary: PGPPublicKey, subkey: PGPPublicKey): Boolean {
        binding.init(JcaPGPContentVerifierBuilderProvider().setProvider(PgpHelper.BOUNCY_PROVIDER), primary)
        return binding.verifyCertification(primary, subkey)
    }

    fun datedKey(rsa: Boolean = false, created: Date = Date(System.currentTimeMillis() - 7 * 86_400_000L)) =
        JcaPGPKeyPair(
            PublicKeyPacket.VERSION_4,
            if (rsa) PublicKeyAlgorithmTags.RSA_GENERAL else PublicKeyAlgorithmTags.EDDSA_LEGACY,
            KeyPairGenerator.getInstance(if (rsa) "RSA" else "Ed25519", PgpHelper.BOUNCY_PROVIDER)
                .apply { if (rsa) initialize(2048) }.generateKeyPair(), created,
        )

    // Reuse the bare key pairs with a fresh generator to replace all self-signatures on renewal.
    fun historicalSigner(
        lifetimeSeconds: Long = 0,
        rsa: Boolean = false,
        key: PGPKeyPair = datedKey(rsa),
        signingSubkey: PGPKeyPair? = null,
        certifiedAt: Date = key.publicKey.creationTime,
        bindingLifetimeSeconds: Long = 0,
        backSignatureLifetimeSeconds: Long = 0,
        certificationLifetimeSeconds: Long = 0,
        primaryFlags: Int? = null,
        userId: String = "Historical <historical@example.com>",
        encryptionBinding: (PGPSignatureSubpacketGenerator.() -> Unit)? = null,
    ): Ring {
        val packets = PGPSignatureSubpacketGenerator().apply {
            setSignatureCreationTime(false, certifiedAt)
            when {
                primaryFlags != null -> setKeyFlags(true, primaryFlags)
                encryptionBinding != null || signingSubkey != null -> setKeyFlags(true, KeyFlags.CERTIFY_OTHER)
            }
            if (lifetimeSeconds > 0) setKeyExpirationTime(false, lifetimeSeconds)
            if (certificationLifetimeSeconds > 0) setSignatureExpirationTime(false, certificationLifetimeSeconds)
        }
        val password = "historical-password"
        val generator = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION, key, userId,
            BcPGPDigestCalculatorProvider()[HashAlgorithmTags.SHA1], packets.generate(), null,
            signerBuilder(key.publicKey), PgpKeys.createSecretKeyEncryptor(password.toCharArray(), 0x60),
        )
        if (signingSubkey != null) {
            // BC's automatic back signature uses wall-clock time. Date both halves explicitly.
            val subkey = signingSubkey.publicKey
            val back = PGPSignatureGenerator(signerBuilder(subkey), subkey).apply {
                init(PGPSignature.PRIMARYKEY_BINDING, signingSubkey.privateKey)
                setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                    setSignatureCreationTime(false, certifiedAt)
                    if (backSignatureLifetimeSeconds > 0) setSignatureExpirationTime(false, backSignatureLifetimeSeconds)
                }.generate())
            }.generateCertification(key.publicKey, subkey)
            val binding = PGPSignatureSubpacketGenerator().apply {
                setSignatureCreationTime(false, certifiedAt)
                setKeyFlags(true, KeyFlags.SIGN_DATA)
                if (lifetimeSeconds > 0) setKeyExpirationTime(false, lifetimeSeconds)
                if (bindingLifetimeSeconds > 0) setSignatureExpirationTime(false, bindingLifetimeSeconds)
                addEmbeddedSignature(false, back)
            }
            generator.addSubKey(signingSubkey, binding.generate(), null)
        }
        if (encryptionBinding != null) {
            require(rsa)
            val binding = PGPSignatureSubpacketGenerator().apply {
                setSignatureCreationTime(false, certifiedAt)
                setKeyFlags(true, KeyFlags.ENCRYPT_COMMS)
                encryptionBinding()
            }
            generator.addSubKey(datedKey(rsa, key.publicKey.creationTime), binding.generate(), null)
        }
        return saveRing("historical", password, generator, signingSubkey?.keyID)
    }

    private fun saveRing(name: String, password: String, generator: PGPKeyRingGenerator, subkeyId: Long?): Ring =
        saveRing(name, password, generator.generatePublicKeyRing(), generator.generateSecretKeyRing(), subkeyId)

    private fun saveRing(
        name: String,
        password: String,
        certificate: PGPPublicKeyRing,
        secret: PGPSecretKeyRing,
        subkeyId: Long?,
    ): Ring {
        val publicPath = File(directory, "$name-public.asc").absolutePath
        val secretPath = File(directory, "$name-secret.asc").absolutePath
        PgpKeys.savePublicKeyRingToFile(certificate, publicPath)
        PgpKeys.saveSecretKeyRingToFile(secret, secretPath)
        val signingKey = if (subkeyId == null) secret.secretKey else secret.getSecretKey(subkeyId)
        return Ring(publicPath, secretPath, password, certificate, signingKey)
    }

    fun withRevocation(ring: Ring, revoker: Ring = ring, target: PGPPublicKey = ring.candidate.key): String {
        val revoked = PGPPublicKey.addCertification(target, revocation(ring, target, revoker))
        val path = File(directory, "with-revocation.asc").absolutePath
        PgpKeys.savePublicKeyRingToFile(PGPPublicKeyRing.insertPublicKey(ring.certificate, revoked), path)
        return path
    }

    fun revocation(ring: Ring, target: PGPPublicKey, revoker: Ring = ring): PGPSignature {
        val primary = ring.certificate.publicKey
        val secret = PgpKeys.loadSecretKeyRing(revoker.secretPath).secretKey
        val generator = PGPSignatureGenerator(signerBuilder(secret.publicKey), secret.publicKey)
        val type = if (target.isMasterKey) PGPSignature.KEY_REVOCATION else PGPSignature.SUBKEY_REVOCATION
        generator.init(type, PgpKeys.getPrivateKey(secret, revoker.password))
        // Even the invalid revocation claims the primary, so an issuer-id check alone cannot pass.
        generator.setUnhashedSubpackets(PGPSignatureSubpacketGenerator().apply {
            setIssuerKeyID(false, primary.keyID)
        }.generate())
        val revocation = if (target.isMasterKey) {
            generator.generateCertification(primary)
        } else {
            generator.generateCertification(primary, target)
        }
        revocation.init(JcaPGPContentVerifierBuilderProvider().setProvider(PgpHelper.BOUNCY_PROVIDER), primary)
        val valid = if (target.isMasterKey) {
            revocation.verifyCertification(primary)
        } else {
            revocation.verifyCertification(primary, target)
        }
        check(valid == (revoker === ring))
        return revocation
    }

    /** A secret copy of [ring] where [key] is a public-only packet, optionally with a verified revocation. */
    fun secretCopyWithPublicOnly(ring: Ring, key: PGPPublicKey, revoked: Boolean = true): String {
        val primary = PgpKeys.loadSecretKeyRing(ring.secretPath).secretKey
        val subkey = if (revoked) PGPPublicKey.addCertification(key, revocation(ring, key)) else key
        val bytes = primary.encoded + subkey.encoded
        val parsed = PGPSecretKeyRing(bytes, BcKeyFingerprintCalculator())
        check(parsed.secretKeys.asSequence().single().isMasterKey && parsed.publicKey.userIDs.hasNext())
        val extra = parsed.extraPublicKeys.asSequence().single()
        check(extra.hasFingerprint(key.fingerprint))
        check(extra.getSignaturesOfType(PGPSignature.SUBKEY_REVOCATION).hasNext() == revoked)
        return File(directory, "public-only-subkey.pgp").apply { writeBytes(bytes) }.absolutePath
    }

    /** [ring] with its only self-certification moved to another user ID, where it does not verify. */
    fun withoutValidSelfCertification(ring: Ring): Ring {
        val primary = ring.certificate.publicKey
        val id = primary.userIDs.asSequence().single()
        val certification = primary.getSignaturesForID(id).asSequence().single()
        val moved = PGPPublicKey.addCertification(
            PGPPublicKey.removeCertification(primary, id), "Moved <moved@example.com>", certification,
        )
        return replaceCertificate(ring, PGPPublicKeyRing.insertPublicKey(ring.certificate, moved), "uncertified")
    }

    /**
     * As GnuPG leaves a certificate whose expiry was extended after one user ID was revoked:
     * the revoked ID keeps its original certification with the old expiry.
     */
    fun renewedAfterRevokedUserId(): Ring {
        val key = datedKey(rsa = true)
        val flags = KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA or KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE
        val old = "Old <old@example.com>"
        val ring = historicalSigner(rsa = true, key = key, primaryFlags = flags, lifetimeSeconds = 2 * DAY, userId = old)
        return withSecondUserId(ring, revokeFirst = true) {
            setKeyFlags(true, flags)
            setKeyExpirationTime(false, 30 * DAY)
        }
    }

    /** Certify a second ID on day four, leaving the original files available as older copies. */
    fun withSecondUserId(
        ring: Ring,
        revokeFirst: Boolean = false,
        certification: PGPSignatureSubpacketGenerator.() -> Unit = {},
    ): Ring {
        val primary = ring.certificate.publicKey
        val created = primary.creationTime.time
        val old = primary.userIDs.asSequence().single()
        val private = PgpKeys.getPrivateKey(ring.signingKey, ring.password)
        fun selfSignature(type: Int, day: Long, id: String, hashed: PGPSignatureSubpacketGenerator.() -> Unit = {}) =
            PGPSignatureGenerator(signerBuilder(primary), primary).apply {
                init(type, private)
                setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                    setSignatureCreationTime(false, Date(created + day * DAY * 1000))
                    hashed()
                }.generate())
            }.generateCertification(id, primary)
        val new = "New <new@example.com>"
        val updated = if (revokeFirst) {
            PGPPublicKey.addCertification(primary, old, selfSignature(PGPSignature.CERTIFICATION_REVOCATION, 3, old))
        } else {
            primary
        }
        val renewed = PGPPublicKey.addCertification(
            updated, new, selfSignature(PGPSignature.POSITIVE_CERTIFICATION, 4, new, certification),
        )
        return replaceCertificate(ring, PGPPublicKeyRing.insertPublicKey(ring.certificate, renewed), "renewed")
    }

    private fun replaceCertificate(ring: Ring, certificate: PGPPublicKeyRing, name: String): Ring {
        val secret = PGPSecretKeyRing.replacePublicKeys(PgpKeys.loadSecretKeyRing(ring.secretPath), certificate)
        val publicPath = File(directory, "$name-public.asc").absolutePath
        val secretPath = File(directory, "$name-secret.asc").absolutePath
        PgpKeys.savePublicKeyRingToFile(certificate, publicPath)
        PgpKeys.saveSecretKeyRingToFile(secret, secretPath)
        return Ring(publicPath, secretPath, ring.password, certificate, secret.getSecretKey(ring.signingId))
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

    fun signedWithMismatchedIssuerFingerprint(text: String): String {
        // A v4 id uses only the last eight bytes. Keep the real lookup id so that ignoring
        // the rest of the hashed fingerprint would accept this otherwise valid signature.
        val fingerprint = sender.candidate.key.fingerprint.copyOf()
        fingerprint[0] = (fingerprint[0].toInt() xor 1).toByte()
        val issuer = IssuerFingerprint(false, PublicKeyPacket.VERSION_4, fingerprint)
        check(issuer.keyID == sender.signingId)
        return message(text, issuerFingerprint = issuer)
    }

    fun signed(text: String): String =
        assertIs<Outcome.Success<String>>(
            client.signAndEncrypt(text, recipient.publicPath.singleKeyRef(), sender.secretPath.singleKeyRef(), sender.password),
        ).value

    fun unsigned(text: String): String =
        assertIs<Outcome.Success<String>>(client.encryptPgpMessage(text, recipient.publicPath.singleKeyRef())).value

    enum class Layout { ONE_PASS, BZIP2, LEADING_SIGNATURE, COMPRESSED_LITERAL, NULL_SESSION_AEAD }

    fun message(
        text: String,
        recipients: List<Ring> = listOf(recipient),
        signers: List<Ring> = listOf(sender),
        layout: Layout = Layout.ONE_PASS,
        signatureType: Int = PGPSignature.BINARY_DOCUMENT,
        signedText: String = text,
        integrity: Boolean = true,
        created: Date? = null,
        lifetimeSeconds: Long = 0,
        issuerFingerprint: IssuerFingerprint? = null,
    ): String {
        val signatures = signers.map { ring ->
            val key = ring.signingKey
            PGPSignatureGenerator(signerBuilder(key.publicKey), key.publicKey).apply {
                init(signatureType, PgpKeys.getPrivateKey(key, ring.password))
                if (created != null || lifetimeSeconds > 0 || issuerFingerprint != null) {
                    val hashed = PGPSignatureSubpacketGenerator().apply {
                        if (created != null) setSignatureCreationTime(false, created)
                        if (lifetimeSeconds > 0) setSignatureExpirationTime(false, lifetimeSeconds)
                        if (issuerFingerprint != null) addCustomSubpacket(issuerFingerprint)
                    }
                    setHashedSubpackets(hashed.generate())
                }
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

        if (layout == Layout.NULL_SESSION_AEAD) return nullSessionAead(recipients.single(), ::packets)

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

    /**
     * A cleartext-signed message, as GnuPG's --clear-sign lays it out. [signedText] is what the
     * signatures cover (canonical form: trailing blanks dropped, CRLF line ends, no final newline).
     * The text must not start a line with a dash: this builder does not dash-escape.
     */
    fun clearSigned(
        text: String,
        signers: List<Ring> = listOf(sender),
        signedText: String = text,
        created: Date? = null,
        lifetimeSeconds: Long = 0,
        hashAlgorithm: Int = HashAlgorithmTags.SHA512,
    ): String {
        require(text.lines().none { it.startsWith("-") })
        val canonical = signedText.lines().joinToString("\r\n") { it.trimEnd(' ', '\t') }.encodeToByteArray()
        val result = ByteArrayOutputStream()
        ArmoredOutputStream(result).use { armor ->
            armor.beginClearText(hashAlgorithm)
            armor.write("$text\n".encodeToByteArray())
            armor.endClearText()
            val out = BCPGOutputStream(armor)
            for (ring in signers) {
                val key = ring.signingKey
                val builder = JcaPGPContentSignerBuilder(key.publicKey.algorithm, hashAlgorithm)
                    .setProvider(PgpHelper.BOUNCY_PROVIDER)
                PGPSignatureGenerator(builder, key.publicKey).apply {
                    init(PGPSignature.CANONICAL_TEXT_DOCUMENT, PgpKeys.getPrivateKey(key, ring.password))
                    if (created != null || lifetimeSeconds > 0) {
                        setHashedSubpackets(PGPSignatureSubpacketGenerator().apply {
                            if (created != null) setSignatureCreationTime(false, created)
                            if (lifetimeSeconds > 0) setSignatureExpirationTime(false, lifetimeSeconds)
                        }.generate())
                    }
                    update(canonical)
                }.generate().encode(out)
            }
        }
        return result.toByteArray().decodeToString()
    }

    private fun nullSessionAead(ring: Ring, packets: (OutputStream) -> Unit): String {
        // BC takes the effective algorithm from the AEAD header, even with a normal v3
        // session-key packet. A NULL algorithm makes getDataStream return the raw packet body.
        val key = PgpKeys.readPublicKey(ring.publicPath)
        val session = JcePublicKeyKeyEncryptionMethodGenerator(key).setProvider(PgpHelper.BOUNCY_PROVIDER)
            .setSecureRandom(SecureRandom())
            .generate(JcePGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256), ByteArray(32))
        val result = ByteArrayOutputStream()
        ArmoredOutputStream(result).use { armor ->
            session.encode(BCPGOutputStream(armor))
            val body = BCPGOutputStream(armor, PacketTags.AEAD_ENC_DATA, ByteArray(4096))
            AEADEncDataPacket(SymmetricKeyAlgorithmTags.NULL, AEADAlgorithmTags.GCM, 0, ByteArray(12)).encode(body)
            // Encoding a nested signature directly on the partial packet stream can finish its header.
            val payload = ByteArrayOutputStream()
            packets(payload)
            payload.writeTo(body)
            body.finish()
        }
        val bytes = result.toByteArray()
        val entry = PGPEncryptedDataList(PGPUtil.getDecoderStream(bytes.inputStream()))[0] as PGPPublicKeyEncryptedData
        val secret = PgpKeys.loadSecretKeyRing(ring.secretPath).getSecretKey(key.keyID)
        val decryptor = JcePublicKeyDataDecryptorFactoryBuilder().setProvider(PgpHelper.BOUNCY_PROVIDER)
            .build(PgpKeys.getPrivateKey(secret, ring.password))
        check(entry.isAEAD && entry.getSessionKey(decryptor).algorithm == SymmetricKeyAlgorithmTags.NULL)
        return bytes.decodeToString()
    }

    fun tampered(armored: String): String {
        // Leave the session key and armor checksum valid so the failure is inside the encrypted container.
        val bytes = PGPUtil.getDecoderStream(armored.byteInputStream()).use { it.readBytes() }
        bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
        val result = ByteArrayOutputStream()
        ArmoredOutputStream(result).use { it.write(bytes) }
        return result.toByteArray().decodeToString()
    }

    fun signerBuilder(key: PGPPublicKey) =
        JcaPGPContentSignerBuilder(key.algorithm, HashAlgorithmTags.SHA512).setProvider(PgpHelper.BOUNCY_PROVIDER)

    companion object {
        const val DAY = 86_400L
        private val rsaRings = ConcurrentHashMap<String, Pair<ByteArray, ByteArray>>()
        private val rsaPrimary by lazy { PgpKeys.createKeyPair(3072, RSA) }
        private val rsaSubkey by lazy { PgpKeys.createKeyPair(3072, RSA) }
    }
}
