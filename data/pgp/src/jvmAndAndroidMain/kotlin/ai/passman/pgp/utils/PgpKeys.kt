package ai.passman.pgp.utils

import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.pgp.SelectedKeyUnavailableException
import ai.passman.pgp.EncryptionKeyUnavailableException
import ai.passman.pgp.SigningKeyUnavailableException
import ai.passman.pgp.UnsupportedRecipientKeyException
import ai.passman.pgp.UnsupportedSigningKeyException
import ai.passman.pgp.unlocking
import ai.passman.crypto.io.DurableFiles
import ai.passman.crypto.io.DurableWriter
import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.keys.model.*
import ai.passman.logging.KLogger
import ai.passman.pgp.utils.PgpHelper.BOUNCY_PROVIDER
import java.io.*
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.spec.ECGenParameterSpec
import java.util.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.bcpg.*
import org.bouncycastle.bcpg.sig.Features
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.crypto.digests.SHA512tDigest
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jce.spec.ElGamalParameterSpec
import org.bouncycastle.math.Primes
import org.bouncycastle.openpgp.*
import org.bouncycastle.openpgp.operator.PBESecretKeyDecryptor
import org.bouncycastle.openpgp.operator.PBESecretKeyEncryptor
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.*
import org.bouncycastle.openpgp.operator.jcajce.*
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider


internal fun PGPSignature.hasKeyFlags(): Boolean =
    hashedSubPackets?.hasSubpacket(SignatureSubpacketTags.KEY_FLAGS) == true

/** Only subkey revocations: what the account keeps of a public-only subkey in a secret ring. */
internal fun PGPPublicKey.isRevocationOnly(): Boolean {
    val signatures = signatures.asSequence().toList()
    return !isMasterKey && signatures.isNotEmpty() && signatures.all { it.signatureType == PGPSignature.SUBKEY_REVOCATION }
}

object PgpKeys {
    private const val SIG_HASH: Int = HashAlgorithmTags.SHA512

    /** Key-agreement algorithms: usable as an encryption subkey, never as a ring's primary. */
    private val ENCRYPTION_ONLY_ALGORITHMS = setOf<PGPKeyAlgo>(X25519, X448)

    /**
     * Algorithms whose primary key signs data itself rather than delegating to a signing subkey.
     * Every EdDSA family member works this way — one signing key is the point of the curve — and
     * ECDSA joins them because a separate ECDSA signing subkey buys nothing over the primary.
     */
    private val SELF_SIGNING_PRIMARIES = setOf<PGPKeyAlgo>(EDDSA, ED25519, ED448, ECDSA)

    /**
     * The NIST curve behind a requested key length. P-521 is offered as "521" because that is its
     * real field size; anything unrecognised lands on P-256, the curve the dropdown defaults to.
     */
    private fun curveForLength(length: Int): ECCurve = when (length) {
        384 -> ECCurve.NIST_P384
        521, 512 -> ECCurve.NIST_P521
        else -> ECCurve.NIST_P256
    }
    private val HASH_PREFERENCES = intArrayOf(
        HashAlgorithmTags.SHA512,
        HashAlgorithmTags.SHA384,
        HashAlgorithmTags.SHA256,
        HashAlgorithmTags.SHA224
    )
    // Advertised algorithm preferences on newly generated keys. Legacy CAST5/3DES entries dropped:
    // preferences are hints to senders, so removing them never breaks reading existing data — it
    // just stops inviting weak 64-bit block ciphers.
    private val SYM_PREFERENCES = intArrayOf(
        SymmetricKeyAlgorithmTags.AES_256,
        SymmetricKeyAlgorithmTags.AES_192,
        SymmetricKeyAlgorithmTags.AES_128
    )
    private val COMP_PREFERENCES = intArrayOf(
        CompressionAlgorithmTags.ZLIB,
        CompressionAlgorithmTags.BZIP2,
        CompressionAlgorithmTags.ZIP,
        CompressionAlgorithmTags.UNCOMPRESSED
    )

    init {
        BouncyCastleRegistry.ensureRegistered()
    }

    /**
     * [s2kCount] is the coded S2K octet (0x60 = 64KiB hashed, 0xff = ~65MB hashed). The default is
     * the maximum, and every ring this app creates takes it: a ring is sealed with a passphrase the
     * user typed, and a typed passphrase deserves every bit of stretching.
     *
     * The parameter exists for the opposite case — a passphrase generated at full entropy (24
     * characters over a 93-character alphabet is ~157 bits), against which the stretch factor is
     * irrelevant while on a phone the maximum costs seconds per key at ring creation and again at
     * every unlock. Nothing passes a low count today; provisioned rings were the only caller that
     * ever did, and the app no longer mints any. Anything that starts generating passphrases again
     * should pass 0x60 rather than pay for stretching that buys nothing.
     *
     * (A digest-provider swap is NOT a way out of the cost: iterated S2K feeds the digest a few
     * dozen bytes at a time, so a native digest drowns in per-call overhead and saves nothing.)
     */
    fun createSecretKeyEncryptor(password: CharArray, s2kCount: Int = 0xff): PBESecretKeyEncryptor {
        val sha256DigestCalculator = BcPGPDigestCalculatorProvider()[HashAlgorithmTags.SHA256]
        return BcPBESecretKeyEncryptorBuilder(
            PGPEncryptedData.AES_256,
            sha256DigestCalculator,
            s2kCount,
        ).build(password)
    }

    fun getSecretKeyRing(privateKeyRingBytes: ByteArray, password: String): PGPSecretKeyRing {
        // getDecoderStream auto-detects armored vs binary: imports copy files verbatim, so a
        // secret ring on disk is not guaranteed to be armored.
        val secretKeyRing = PGPUtil.getDecoderStream(ByteArrayInputStream(privateKeyRingBytes)).use {
            PGPObjectFactory(it, JcaKeyFingerprintCalculator()).nextObject() as PGPSecretKeyRing
        }
        // Test if we got the right password
        val decryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(password.toCharArray())
        unlocking { secretKeyRing.secretKey.extractPrivateKey(decryptor) }
        return secretKeyRing
    }

    fun getPublicKeyRing(publicKeyRingBytes: ByteArray): PGPPublicKeyRing {
        return ArmoredInputStream(ByteArrayInputStream(publicKeyRingBytes)).use {
            val pgpObjectFactory = PGPObjectFactory(it, JcaKeyFingerprintCalculator())
            pgpObjectFactory.nextObject() as PGPPublicKeyRing
        }
    }

    private fun PGPPublicKey.matches(fingerprint: String?): Boolean =
        isMasterKey && (fingerprint == null || getFingerprint().toHexString().equals(fingerprint, ignoreCase = true))

    // Path-only callers must supply a single certificate. Never choose by file order.
    fun readPublicKey(publicKeyPath: String): PGPPublicKey = readPublicKey(publicKeyPath, null, emptyList())

    fun readPublicKey(recipient: PgpKeyRef, account: List<PGPPublicKeyRing> = emptyList()): PGPPublicKey =
        readPublicKey(recipient.path, recipient.primaryFingerprint, account)

    // Inspect the same bytes we parse. BC can silently omit an unknown subkey and leave
    // an older usable-looking key behind. Synced rings must stay intact on disk.
    private fun messageRings(path: String, fingerprint: String?, signing: Boolean): List<PGPKeyRing> {
        val packets = File(path).inputStream().use { raw -> PGPUtil.getDecoderStream(raw).firstBlock() }
        when (val support = inspectKeyRingSupport(packets)) {
            is PgpKeyRingSupport.UnsupportedAlgorithm -> {
                if (signing) throw UnsupportedSigningKeyException(support.algorithmId)
                throw UnsupportedRecipientKeyException(support.algorithmId)
            }
            PgpKeyRingSupport.NotAKeyRing -> throw SelectedKeyUnavailableException()
            PgpKeyRingSupport.Supported -> Unit
        }

        val rings = PGPObjectFactory(packets, BcKeyFingerprintCalculator()).asSequence()
            .filterIsInstance<PGPKeyRing>().toList()
        val primary = rings.firstOrNull { it.publicKey.matches(fingerprint) }?.publicKey
            ?: throw SelectedKeyUnavailableException()
        for (ring in rings) {
            if (ring.publicKey.hasFingerprint(primary.fingerprint)) continue
            if (fingerprint == null || ring.publicKey.keyID == primary.keyID) throw SelectedKeyUnavailableException()
        }
        return rings.filter { it.publicKey.hasFingerprint(primary.fingerprint) }
    }

    // Only the selected file supplies candidate keys. The account can supply newer certifications.
    private fun List<PGPKeyRing>.copiesIn(account: List<PGPPublicKeyRing>): List<PGPPublicKeyRing> {
        val fingerprint = first().publicKey.fingerprint
        val selected = map { if (it is PGPSecretKeyRing) it.toCertificate() else it as PGPPublicKeyRing }
        return selected + account.filter { it.publicKey.hasFingerprint(fingerprint) }
    }

    private fun readPublicKey(path: String, fingerprint: String?, account: List<PGPPublicKeyRing>): PGPPublicKey {
        val selected = messageRings(path, fingerprint, signing = false)
        val copies = selected.copiesIn(account)
        val now = System.currentTimeMillis()
        val flags = KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE
        val flagless = copies.none { it.carriesKeyFlags() }
        val keys = selected.asSequence().flatMap { it.publicKeys.asSequence() }
            .filter { it.isEncryptionKey }.distinctBy { it.fingerprint.toHexString() }
        for (key in keys) {
            val usage = PgpHelper.verifiedUsageNow(copies, key, signing = false, now) ?: continue
            // Preserve certify-only RSA compatibility exclusively for master-only certificates.
            // Every equally recent flag set must qualify by itself, not only their intersection.
            val legacyRsa = key.algorithm == PublicKeyAlgorithmTags.RSA_GENERAL &&
                usage.isNotEmpty() && usage.all { it == KeyFlags.CERTIFY_OTHER } && copies.all { it.size() == 1 }
            if (flagless || legacyRsa || usage.agreed() and flags != 0) return key
        }
        throw EncryptionKeyUnavailableException()
    }

    fun readSecretKey(path: String): PGPSecretKey = signingKey(path, null, emptyList())

    fun readSecretKey(signer: PgpKeyRef, account: List<PGPPublicKeyRing> = emptyList()): PGPSecretKey =
        signingKey(signer.path, signer.primaryFingerprint, account)

    private fun signingKey(path: String, fingerprint: String?, account: List<PGPPublicKeyRing>): PGPSecretKey {
        val selected = messageRings(path, fingerprint, signing = true)
        val copies = selected.copiesIn(account)
        val hasFlags = copies.any { it.carriesKeyFlags() }
        val now = System.currentTimeMillis()
        val keys = selected.asSequence().filterIsInstance<PGPSecretKeyRing>().flatMap { it.secretKeys.asSequence() }
            .filter { it.isSigningKey && !it.isPrivateKeyEmpty }.distinctBy { it.fingerprint.toHexString() }
        for (key in keys) {
            val usage = PgpHelper.verifiedUsageNow(copies, key.publicKey, signing = true, now)?.agreed() ?: continue
            if (!hasFlags || usage and KeyFlags.SIGN_DATA != 0) return key
        }
        throw SigningKeyUnavailableException()
    }

    /**
     * Hashed flags on any primary certification, direct-key signature or subkey binding
     * disable legacy fallback regardless of issuer or validity. Only verified self-signatures
     * and bindings grant usage in [PgpHelper.verifiedUsageNow], so damaged or foreign signatures can
     * cause refusal but can never enable fallback.
     */
    private fun PGPPublicKeyRing.carriesKeyFlags(): Boolean {
        for (key in publicKeys) {
            if (!key.isMasterKey) {
                val bindings = key.getSignaturesOfType(PGPSignature.SUBKEY_BINDING)
                if (bindings.asSequence().any { it.hasKeyFlags() }) return true
                continue
            }
            for (signature in key.signatures) {
                if (!signature.isCertification() && signature.signatureType != PGPSignature.DIRECT_KEY) continue
                if (signature.hasKeyFlags()) return true
            }
        }
        return false
    }

    fun getPrivateKey(secretKey: PGPSecretKey, password: String): PGPPrivateKey =
        unlocking {
            secretKey.extractPrivateKey(
                BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider())
                    .build(password.toCharArray())
            )
        }

    fun findSecretKey(secretKeyRing: PGPSecretKeyRing, keyID: Long, passphrase: String): PGPPrivateKey? {
        val secretKey = secretKeyRing.getSecretKey(keyID)
        return unlocking {
            secretKey?.extractPrivateKey(
                JcePBESecretKeyDecryptorBuilder().setProvider(BOUNCY_PROVIDER).build(passphrase.toCharArray())
            )
        }
    }

    fun findSecretKey(secretKeyStream: InputStream, keyID: Long, pass: CharArray): PGPPrivateKey? {
        // val privateKeyStream = FileInputStream(File(privateKeyPath))
        val pgpSec = PGPSecretKeyRingCollection(PGPUtil.getDecoderStream(secretKeyStream), BcKeyFingerprintCalculator())
        val pgpSecKey: PGPSecretKey = pgpSec.getSecretKey(keyID) ?: return null
        val keyDecryptor: PBESecretKeyDecryptor =
            JcePBESecretKeyDecryptorBuilder(
                JcaPGPDigestCalculatorProviderBuilder()
                    .setProvider(BOUNCY_PROVIDER)
                    .build()
            ).setProvider(BOUNCY_PROVIDER).build(pass)
        return unlocking { pgpSecKey.extractPrivateKey(keyDecryptor) }
    }

    fun getSecretSignKeyFromCollection(input: InputStream?): PGPSecretKey? {
        val secretKeyRinCollection = PGPSecretKeyRingCollection(
            PGPUtil.getDecoderStream(input),
            BcKeyFingerprintCalculator()
        )

        secretKeyRinCollection.keyRings.forEach { secretKeyRing ->
            secretKeyRing.secretKeys.forEach {
                if (it.isSigningKey) {
                    return it
                }
            }
        }

         return null
    }

    fun findPublicKeyById(path: String, keyID: Long): PGPPublicKey? =
        findSignerById(path, keyID)?.key

    internal fun findSignerById(path: String, keyID: Long): PgpHelper.SignerCandidate? {
        forEachCertificate(File(path)) { ring ->
            ring.publicKeys.asSequence().firstOrNull { it.keyID == keyID && !it.isRevocationOnly() }
                ?.let { return PgpHelper.SignerCandidate(ring, it) }
        }
        return null
    }

    fun readCertificates(file: File): List<PGPPublicKeyRing> = buildList {
        forEachCertificate(file) { add(it) }
        // Some invalid files decode to an empty stream without a parser exception.
        require(isNotEmpty()) { "No OpenPGP key ring in file" }
    }

    private inline fun forEachCertificate(file: File, visit: (PGPPublicKeyRing) -> Unit) {
        file.inputStream().use { raw ->
            // The account listing and import inspection stop at the first armor boundary.
            val factory = PGPObjectFactory(PGPUtil.getDecoderStream(raw), JcaKeyFingerprintCalculator())
            while (true) {
                when (val packet = factory.nextObject() ?: break) {
                    is PGPPublicKeyRing -> if (packet.publicKey.isMasterKey) visit(packet)
                    is PGPSecretKeyRing -> {
                        // toCertificate also includes public-only extras that the secret-key listing omits.
                        // They never become keys of their own, but their revocations still count.
                        val certificate = if (packet.extraPublicKeys.hasNext()) {
                            val revocations = packet.extraPublicKeys.asSequence().mapNotNull { it.revocationsOnly() }
                            PGPPublicKeyRing((packet.secretKeys.asSequence().map { it.publicKey } + revocations).toList())
                        } else {
                            packet.toCertificate()
                        }
                        if (certificate.publicKey.isMasterKey) visit(certificate)
                    }
                }
            }
        }
    }

    /** A public-only subkey reduced to its subkey revocations, or null if it carries none. */
    private fun PGPPublicKey.revocationsOnly(): PGPPublicKey? {
        if (isMasterKey || !getSignaturesOfType(PGPSignature.SUBKEY_REVOCATION).hasNext()) return null
        return signatures.asSequence().filter { it.signatureType != PGPSignature.SUBKEY_REVOCATION }.toList()
            .fold(this) { key, signature -> PGPPublicKey.removeCertification(key, signature) }
    }

    private fun List<Int>.agreed(): Int = reduceOrNull { a, b -> a and b } ?: 0

    /**
     * Everything up to the first end of armor, as the listing's object factory reads it. A bulk
     * read of BC's armor decoder can consume that end and continue into the next armored block.
     */
    private fun InputStream.firstBlock(): ByteArray {
        val out = ByteArrayOutputStream()
        while (true) {
            val next = read()
            if (next < 0) return out.toByteArray()
            out.write(next)
        }
    }

    fun loadPublicKeys(path: String): PGPPublicKeyRingCollection {
        FileInputStream(path).use { fis ->
            ArmoredInputStream(fis).use { ais ->
                return PGPPublicKeyRingCollection(ais, JcaKeyFingerprintCalculator())
            }
        }
    }

    fun loadSecretKeys(path: String): PGPSecretKeyRingCollection {
        FileInputStream(path).use { fis ->
            ArmoredInputStream(fis).use { ais ->
                return PGPSecretKeyRingCollection(ais, JcaKeyFingerprintCalculator())
            }
        }
    }

    fun loadPublicKeyRing(path: String): PGPPublicKeyRing {
        FileInputStream(path).use { fis ->
            return PGPPublicKeyRing(PGPUtil.getDecoderStream(fis), JcaKeyFingerprintCalculator())
        }
    }

    fun loadSecretKeyRing(key: PgpKeyRef): PGPSecretKeyRing =
        loadSecretKeyRing(key.path, key.primaryFingerprint)

    fun loadSecretKeyRing(path: String): PGPSecretKeyRing = loadSecretKeyRing(path, null)

    private fun loadSecretKeyRing(path: String, fingerprint: String?): PGPSecretKeyRing =
        FileInputStream(path).use { input ->
            PGPObjectFactory(PGPUtil.getDecoderStream(input), JcaKeyFingerprintCalculator())
                .asSequence().filterIsInstance<PGPSecretKeyRing>()
                .filter { it.publicKey.matches(fingerprint) }
                .singleOrNull() ?: throw SelectedKeyUnavailableException()
        }

    fun getSecretSignKeyFromRing(secretKeyRing: PGPSecretKeyRing): PGPSecretKey? {
        secretKeyRing.secretKeys.forEach {
            if (it.isSigningKey) {
                return it
            }
        }

        return null
    }

    fun getPublicEncryptKeyFromRing(secretKeyRing: PGPSecretKeyRing): PGPPublicKey? {
        secretKeyRing.publicKeys.forEach {
            if (it.isEncryptionKey) {
                return it
            }
        }

        return null
    }

    fun getMasterPublicKeyFromKeyRing(publicKeyRing: PGPPublicKeyRing): PGPPublicKey? {
        publicKeyRing.publicKeys.forEach { key ->
            if (key.isMasterKey) {
                return key
            }
        }
        return null
    }

    fun exportPublicKeyAsAsciiArmored(publicKey: PGPPublicKey): String {
        val byteArrayOutputStream = ByteArrayOutputStream()
        val armoredOutputStream = ArmoredOutputStream(byteArrayOutputStream)

        publicKey.encode(armoredOutputStream)

        armoredOutputStream.close()

        return byteArrayOutputStream.toString()
    }


    fun exportSecretKeyAsAsciiArmored(secretKey: PGPSecretKey): String {
        val byteArrayOutputStream = ByteArrayOutputStream()
        val armoredOutputStream = ArmoredOutputStream(byteArrayOutputStream)

        secretKey.encode(armoredOutputStream)

        armoredOutputStream.close()

        return byteArrayOutputStream.toString()
    }

    fun exportSecretKeyAsAsciiArmored(bytes: ByteArray): String {
        val byteArrayOutputStream = ByteArrayOutputStream()
        val armoredOutputStream = ArmoredOutputStream(byteArrayOutputStream)
        armoredOutputStream.write(bytes)
        armoredOutputStream.close()
        return byteArrayOutputStream.toString()
    }

    /**
     * Publish a secret key ring durably.
     *
     * Was a plain truncating `FileOutputStream`, so a throw or a power cut part-way left a partial
     * secret key file where the only copy had been. Reached from the create-key screen through
     * `LocalPgpRepository.createKey`, on both its fresh-ring and existing-ring branches — which is why
     * `PgpClient`'s own injectable writer does not cover it and [durable] is a parameter here.
     *
     * The armored stream is closed **inside** the block: `ArmoredOutputStream` writes its CRC and
     * `-----END-----` footer on `close()`, not on `flush()`, so publishing before that close would
     * durably write a ring that cannot be parsed.
     */
    fun saveSecretKeyRingToFile(
        secretKeyRing: PGPSecretKeyRing,
        filename: String,
        durable: DurableWriter = DurableFiles,
    ) {
        durable.write(File(filename)) { raw ->
            ArmoredOutputStream(raw).use { secretKeyRing.encode(it) }
        }
    }

    /** As [saveSecretKeyRingToFile], for the public half. */
    fun savePublicKeyRingToFile(
        publicKeyRing: PGPPublicKeyRing,
        filename: String,
        durable: DurableWriter = DurableFiles,
    ) {
        durable.write(File(filename)) { raw ->
            ArmoredOutputStream(raw).use { publicKeyRing.encode(it) }
        }
    }

    fun createPgpKeyRingGenerator(
        userId: String,
        algorithm: PGPKeyAlgo,
        length: Int,
        expirationInSeconds: Long,
        password: String,
        s2kCount: Int = 0xff,
    ): PGPKeyRingGenerator {
        // bcpg only supports SHA-1 for the secret-key checksum; the S2K digest is SHA-256.
        val sha1Calc = BcPGPDigestCalculatorProvider()[HashAlgorithmTags.SHA1]

        val secretKeyEncryptor = createSecretKeyEncryptor(password.toCharArray(), s2kCount)

        // An encryption-only algorithm cannot carry a ring: there would be nothing to certify the
        // user id with. Those algorithms are valid as the *subkey* each branch below pairs in.
        require(algorithm !in ENCRYPTION_ONLY_ALGORITHMS) {
            "$algorithm is an encryption algorithm and cannot be a ring's primary key"
        }

        val primaryAlgo = when (algorithm) {
            DSA -> DSA
            ECDH -> ECDSA
            ECDSA -> ECDSA
            EDDSA -> EDDSA
            ED25519 -> ED25519
            ED448 -> ED448
            ELGAMAL -> DSA
            RSA -> RSA
            X25519 -> X25519
            X448 -> X448
        }

        val signAlgo = when (algorithm) {
            DSA -> ELGAMAL
            ECDH -> ECDSA
            ECDSA -> ECDSA
            EDDSA -> EDDSA
            ED25519 -> ED25519
            ED448 -> ED448
            ELGAMAL -> ELGAMAL
            RSA -> RSA
            X25519 -> X25519
            X448 -> X448
        }

        val encryptAlgo = when (algorithm) {
            DSA -> ELGAMAL
            ECDH -> ECDH
            ECDSA -> ECDH
            EDDSA -> ECDH
            ED25519 -> X25519
            ED448 -> X448
            ELGAMAL -> ELGAMAL // doesn't matter
            RSA -> RSA
            X25519 -> X25519
            X448 -> X448
        }

        // NIST EC is the only family here whose size is still a choice, and the UI expresses that
        // as the same "length" dropdown every other algorithm uses. Map it to a curve rather than
        // threading a second parameter through every caller for one algorithm's benefit.
        val curve = if (algorithm == ECDSA || algorithm == ECDH) curveForLength(length) else null

        // The primary key and its subkeys are independent, and at RSA-4096 each costs seconds of
        // CPU, so they are generated concurrently. runBlocking is acceptable behind this
        // synchronous API: the keygens run on Dispatchers.Default, the blocked caller thread does
        // none of the work.
        val (primaryKey, encryptionKey, signingKey) = runBlocking {
            val primary = async(Dispatchers.Default) { createKeyPair(length, primaryAlgo, curve) }
            val encryption = if (algorithm != DSA) {
                async(Dispatchers.Default) { createKeyPair(length, encryptAlgo, curve) }
            } else {
                null
            }
            val signing = if (algorithm != ELGAMAL && algorithm !in SELF_SIGNING_PRIMARIES) {
                async(Dispatchers.Default) { createKeyPair(length, signAlgo, curve) }
            } else {
                null
            }
            Triple(primary.await(), encryption?.await(), signing?.await())
        }
        val primarySubpackets = PGPSignatureSubpacketGenerator()
        primarySubpackets.setKeyFlags(
            true,
            KeyFlags.CERTIFY_OTHER or (if (algorithm in SELF_SIGNING_PRIMARIES) KeyFlags.SIGN_DATA else 0),
        )
        primarySubpackets.setPreferredHashAlgorithms(false, HASH_PREFERENCES)
        primarySubpackets.setPreferredSymmetricAlgorithms(false, SYM_PREFERENCES)
        primarySubpackets.setPreferredCompressionAlgorithms(false, COMP_PREFERENCES)
        primarySubpackets.setFeature(false, Features.FEATURE_MODIFICATION_DETECTION)
        primarySubpackets.setIssuerFingerprint(false, primaryKey.publicKey)

        if (expirationInSeconds > 0) {
            primarySubpackets.setKeyExpirationTime(false, expirationInSeconds)
        }

        val contentSignerBuilder = certificationSignerBuilder(primaryKey.publicKey.algorithm)

        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION,
            primaryKey,
            userId,
            sha1Calc,
            primarySubpackets.generate(),
            null,
            contentSignerBuilder,
            secretKeyEncryptor,
        )

        if (encryptionKey != null) {
            val encryptionKeySubpackets = PGPSignatureSubpacketGenerator()
            encryptionKeySubpackets.setKeyFlags(true, KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE)
            encryptionKeySubpackets.setIssuerFingerprint(false, primaryKey.publicKey)
            gen.addSubKey(encryptionKey, encryptionKeySubpackets.generate(), null)
        }

        if (signingKey != null) {
            val signingKeySubpacket = PGPSignatureSubpacketGenerator()
            signingKeySubpacket.setKeyFlags(true, KeyFlags.SIGN_DATA)
            signingKeySubpacket.setIssuerFingerprint(false, primaryKey.publicKey)
            gen.addSubKey(signingKey, signingKeySubpacket.generate(), null, contentSignerBuilder)
        }

        return gen
    }

    fun addNewKeyPairToSecretRing(
        existingRing: PGPSecretKeyRing,
        newKeyPair: PGPKeyPair,
        userID: String,
        passphrase: CharArray,
    ): PGPSecretKeyRing {
        // bcpg only supports SHA-1 for the secret-key checksum; the S2K digest is SHA-256.
        val sha1Calc = BcPGPDigestCalculatorProvider()[HashAlgorithmTags.SHA1]

        val contentSignerBuilder =
            JcaPGPContentSignerBuilder(newKeyPair.publicKey.algorithm, HashAlgorithmTags.SHA512)

        val secretKeyEncryptor = createSecretKeyEncryptor(passphrase)

        val newSecretKey = PGPSecretKey(
            PGPSignature.POSITIVE_CERTIFICATION,
            newKeyPair,
            userID,
            sha1Calc,
            null,
            null,
            contentSignerBuilder,
            secretKeyEncryptor
        )

        return PGPSecretKeyRing.insertSecretKey(existingRing, newSecretKey)
    }

    fun addPublicKeyToRing(
        existingRing: PGPPublicKeyRing,
        pgpKeyPair: PGPKeyPair,
    ): PGPPublicKeyRing {
        val newPublicKey = pgpKeyPair.publicKey
        return PGPPublicKeyRing.insertPublicKey(existingRing, newPublicKey)
    }

    /**
     * Conscrypt ("AndroidOpenSSL") runs RSA keygen natively in BoringSSL, several times faster
     * than BouncyCastle's Java implementation. The generated KeyPair is provider-neutral —
     * [JcaPGPKeyPair] only reads the standard RSA key interfaces — so only speed changes. Where
     * Conscrypt is absent (desktop), BC stays the generator.
     */
    private fun rsaKeyPairGenerator(): KeyPairGenerator =
        Security.getProvider("AndroidOpenSSL")
            ?.let { KeyPairGenerator.getInstance("RSA", it) }
            ?: KeyPairGenerator.getInstance("RSA", BouncyCastleRegistry.provider)

    /**
     * The signer for a new ring's certification signatures. The signature bytes are identical
     * whichever provider computes them; Conscrypt just does the RSA private-key math natively,
     * where BC's Java implementation costs hundreds of milliseconds per RSA-4096 signature on a
     * phone. Restricted to RSA because that is the only algorithm Conscrypt is guaranteed to sign
     * ([JcaPGPKeyPair] keeps the original Conscrypt key, so the JCA signer uses it directly);
     * everything else keeps the BC signer it always had.
     */
    private fun certificationSignerBuilder(keyAlgorithm: Int): PGPContentSignerBuilder {
        val conscrypt = Security.getProvider("AndroidOpenSSL")
        return if (conscrypt != null &&
            (keyAlgorithm == PGPPublicKey.RSA_GENERAL || keyAlgorithm == PGPPublicKey.RSA_SIGN)
        ) {
            JcaPGPContentSignerBuilder(keyAlgorithm, SIG_HASH).setProvider(conscrypt)
        } else {
            BcPGPContentSignerBuilder(keyAlgorithm, SIG_HASH)
        }
    }

    fun createKeyPair(keySize:Int, keyAlgorithm: PGPKeyAlgo, curve: ECCurve? = null): PGPKeyPair {
        require(keyAlgorithm != ECDSA || curve != null) { "ECDSA needs a curve" }

        val algorithm: Int
        val keyGen: KeyPairGenerator

        when (keyAlgorithm) {
            RSA -> {
                keyGen = rsaKeyPairGenerator()
                keyGen.initialize(keySize, SecureRandom())
                algorithm = PGPPublicKey.RSA_GENERAL
            }

            DSA -> {
                keyGen = KeyPairGenerator.getInstance(
                    "DSA",
                    BouncyCastleRegistry.provider
                )
                keyGen.initialize(keySize, SecureRandom())
                algorithm = PGPPublicKey.DSA
            }

            ELGAMAL -> {
                keyGen = KeyPairGenerator.getInstance(
                    "ElGamal",
                    BouncyCastleRegistry.provider
                )
                val p = Primes.generateSTRandomPrime(
                    SHA512tDigest(256),
                    keySize,
                    SecureRandom().generateSeed(keySize/2)
                ).prime
                val g = BigInteger("2")
                val elParams = ElGamalParameterSpec(p, g)
                keyGen.initialize(elParams)
                algorithm = PGPPublicKey.ELGAMAL_ENCRYPT
            }

            ECDSA -> {
                val ecParamSpec = when (curve!!) {
                    ECCurve.NIST_P256 -> ECGenParameterSpec("P-256")
                    ECCurve.NIST_P384 -> ECGenParameterSpec("P-384")
                    ECCurve.NIST_P521 -> ECGenParameterSpec("P-521")
                    ECCurve.Secp256k1 -> ECGenParameterSpec("secp256k1")
                }
                keyGen = KeyPairGenerator.getInstance(
                    "ECDSA",
                    BouncyCastleRegistry.provider
                )
                keyGen.initialize(ecParamSpec, SecureRandom())
                algorithm = PGPPublicKey.ECDSA
            }

            ECDH -> {
                if (curve == null) {
                    keyGen = KeyPairGenerator.getInstance(
                        "X25519",
                        BouncyCastleRegistry.provider,
                    )
                } else {
                    val ecParamSpec = when (curve) {
                        ECCurve.NIST_P256 -> ECGenParameterSpec("P-256")
                        ECCurve.NIST_P384 -> ECGenParameterSpec("P-384")
                        ECCurve.NIST_P521 -> ECGenParameterSpec("P-521")
                        ECCurve.Secp256k1 -> ECGenParameterSpec("secp256k1")
                    }
                    keyGen = KeyPairGenerator.getInstance(
                        "ECDH",
                        BouncyCastleRegistry.provider,
                    )
                    keyGen.initialize(ecParamSpec, SecureRandom())
                }
                algorithm = PublicKeyAlgorithmTags.ECDH
            }

            EDDSA -> {
                keyGen = KeyPairGenerator.getInstance(
                    "Ed25519",
                    BouncyCastleRegistry.provider
                )
                algorithm = PublicKeyAlgorithmTags.EDDSA_LEGACY
            }

            // The RFC 9580 codepoints. Same underlying curves as the legacy pair above, but each
            // algorithm carries its own tag instead of riding on EdDSA/ECDH with a curve OID
            // inside. No initialize() call: the curve IS the algorithm, so there is no size or
            // parameter to pick, and passing one throws.
            ED25519 -> {
                keyGen = KeyPairGenerator.getInstance("Ed25519", BouncyCastleRegistry.provider)
                algorithm = PublicKeyAlgorithmTags.Ed25519
            }

            X25519 -> {
                keyGen = KeyPairGenerator.getInstance("X25519", BouncyCastleRegistry.provider)
                algorithm = PublicKeyAlgorithmTags.X25519
            }

            ED448 -> {
                keyGen = KeyPairGenerator.getInstance("Ed448", BouncyCastleRegistry.provider)
                algorithm = PublicKeyAlgorithmTags.Ed448
            }

            X448 -> {
                keyGen = KeyPairGenerator.getInstance("X448", BouncyCastleRegistry.provider)
                algorithm = PublicKeyAlgorithmTags.X448
            }
        }

        val started = System.currentTimeMillis()
        val generated = keyGen.genKeyPair()
        KLogger.d {
            "createKeyPair: $keyAlgorithm/$keySize via ${keyGen.provider.name} " +
                "took ${System.currentTimeMillis() - started}ms"
        }

        return JcaPGPKeyPair(PublicKeyPacket.VERSION_4, algorithm, generated, Date())
    }


}
