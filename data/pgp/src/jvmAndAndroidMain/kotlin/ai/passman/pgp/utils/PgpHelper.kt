package ai.passman.pgp.utils

import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.pgp.unlocking
import ai.passman.pgp.MessageNotSignedException
import ai.passman.pgp.NotSignedBySelectedKeyException
import ai.passman.pgp.SignatureMismatchException
import ai.passman.pgp.SignerKeyInvalidException
import ai.passman.pgp.SignerKeyInvalidException.Reason
import ai.passman.pgp.SignerKeyNotFoundException
import ai.passman.pgp.UnsupportedMessageException
import ai.passman.pgp.UnsupportedMessageException.Reason.MULTIPLE_SIGNATURES
import ai.passman.pgp.UnsupportedMessageException.Reason.UNSIGNED_CONTENT
import ai.passman.pgp.UnsupportedMessageException.Reason.UNSUPPORTED_FORMAT
import ai.passman.pgp.utils.TextUtils.processLine
import ai.passman.pgp.utils.TextUtils.readInputLine
import java.io.*
import java.security.SecureRandom
import java.util.*
import kotlin.coroutines.cancellation.CancellationException
import org.bouncycastle.bcpg.*
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.*
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory
import org.bouncycastle.openpgp.operator.jcajce.*
import org.bouncycastle.util.io.Streams

object PgpHelper {
    var BOUNCY_PROVIDER = BouncyCastleProvider()

    fun encryptFile(outStream: OutputStream, plaintext: File, encKey: PGPPublicKey, armor: Boolean, withIntegrityCheck: Boolean) {
        if (encKey.isEncryptionKey.not()){
            return
        }

        val out = if (armor) { ArmoredOutputStream(outStream) } else { outStream }
        val bOut = ByteArrayOutputStream()
        val comData = PGPCompressedDataGenerator(PGPCompressedData.ZIP)

        PGPUtil.writeFileToLiteralData(
            comData.open(bOut),
            PGPLiteralData.BINARY,
            plaintext,
        )
        comData.close()


        val dataEncryptor: JcePGPDataEncryptorBuilder =
            JcePGPDataEncryptorBuilder(PGPEncryptedData.AES_256)
                .setWithIntegrityPacket(withIntegrityCheck)
                .setSecureRandom(SecureRandom())
                .setProvider(BOUNCY_PROVIDER)
        val cPk = PGPEncryptedDataGenerator(dataEncryptor)
        val methodGenerator =
            JcePublicKeyKeyEncryptionMethodGenerator(encKey).setProvider(BOUNCY_PROVIDER).setSecureRandom(SecureRandom())
        cPk.addMethod(methodGenerator)
        val bytes: ByteArray = bOut.toByteArray()
        val cOut: OutputStream = cPk.open(out, bytes.size.toLong())
        cOut.write(bytes)
        cOut.close()
        out.close()
    }

    fun decryptFile(
        inputStream: InputStream,
        out: OutputStream,
        secretKeyIn: PGPSecretKeyRing,
        passphrase: String,
    ): PgpSignatureStatus {
        val signatures = readPgpMessage(inputStream, out, secretKeyIn, passphrase, allowPbe = true)
        val packets = signatures.leading + signatures.trailing
        if (signatures.onePass.isEmpty() && packets.isEmpty()) return PgpSignatureStatus.Unsigned

        // The issuer id is optional. Its absence says nothing about whether a signature was present.
        val claims = linkedSetOf<Long>()
        for (header in signatures.onePass) claims.add(header.keyID)
        for (signature in packets) {
            for (issuer in signature.keyIdentifiers) claims.add(issuer.keyId)
        }
        claims.remove(0L)
        return PgpSignatureStatus.Unchecked(claims.toList())
    }

    fun clearSign(message: ByteArray, pgpSecKey: PGPSecretKey, pass: CharArray, digestName: String = "SHA256"): ByteArray {
        val out = ByteArrayOutputStream()
        val digest: Int = when (digestName) {
            "SHA256" -> PGPUtil.SHA256
            "SHA384" -> PGPUtil.SHA384
            "SHA512" -> PGPUtil.SHA512
            else -> PGPUtil.SHA256
        }

        val cryptFactory = JcePBESecretKeyDecryptorBuilder().setProvider(BOUNCY_PROVIDER).build(pass)
        val pgpPrivKey = unlocking { pgpSecKey.extractPrivateKey(cryptFactory) }

        val sGen = PGPSignatureGenerator(
            JcaPGPContentSignerBuilder(pgpSecKey.publicKey.algorithm, digest).setProvider(BOUNCY_PROVIDER),
            pgpSecKey.publicKey,
        )
        val spGen = PGPSignatureSubpacketGenerator()
        sGen.init(PGPSignature.CANONICAL_TEXT_DOCUMENT, pgpPrivKey)
        val it: Iterator<*> = pgpSecKey.publicKey.userIDs
        if (it.hasNext()) {
            spGen.addSignerUserID(false, it.next() as String?)
            sGen.setHashedSubpackets(spGen.generate())
        }
        val fIn: InputStream = ByteArrayInputStream(message)
        val aOut = ArmoredOutputStream(out)
        aOut.beginClearText(digest)

        // note the last \n/\r/\r\n in the file is ignored
        val lineOut = ByteArrayOutputStream()
        var lookAhead: Int = readInputLine(lineOut, fIn)
        processLine(aOut, sGen, lineOut.toByteArray())
        if (lookAhead != -1) {
            do {
                lookAhead = readInputLine(lineOut, lookAhead, fIn)
                sGen.update('\r'.code.toByte())
                sGen.update('\n'.code.toByte())
                processLine(aOut, sGen, lineOut.toByteArray())
            } while (lookAhead != -1)
        }
        fIn.close()
        aOut.endClearText()
        val bOut = BCPGOutputStream(aOut)
        sGen.generate().encode(bOut)
        aOut.close()
        return out.toByteArray()
    }

    /**
     * Verify a cleartext-signed [message] against the certificate the user chose. [certificate]
     * holds every known copy of that one certificate, so a revocation or a newer expiry in any
     * copy counts. Candidate resolution, signature policy and validity are those of
     * [decryptAndVerify]; a signature by any other key is refused, wherever that key is imported.
     */
    fun verifyClearSign(message: ByteArray, certificate: List<PGPPublicKeyRing>): PgpSignatureStatus.Verified {
        val chosen = certificate.first().publicKey.fingerprint
        require(certificate.all { it.publicKey.hasFingerprint(chosen) })
        val input = ByteArrayInputStream(message)
        val aIn = ArmoredInputStream(input)
        // ArmoredInputStream parses the BEGIN PGP SIGNED MESSAGE header in its constructor.
        if (!aIn.isClearText) throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        requireOneSignedBlock(message)
        val bout = ByteArrayOutputStream()

        // write out signed section.
        // note: trailing white space needs to be removed from the end of
        // each line RFC 4880 Section 7.1
        val lineOut = ByteArrayOutputStream()
        var lookAhead = readInputLine(lineOut, aIn)
        // Always write the first line we read while in clearText mode, even when
        // lookAhead came back as -1 (single-line cleartext: the byte after the trailing
        // newline triggers the transition to signature mode and returns -1).
        bout.write(lineOut.toByteArray())
        while (lookAhead != -1 && aIn.isClearText) {
            lookAhead = readInputLine(lineOut, lookAhead, aIn)
            bout.write(lineOut.toByteArray())
        }

        val factory = PGPObjectFactory(aIn, JcaKeyFingerprintCalculator())
        val signatures = factory.nextObject() as? PGPSignatureList ?: throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        if (signatures.isEmpty) throw MessageNotSignedException()
        if (signatures.size() > 1) throw UnsupportedMessageException(MULTIPLE_SIGNATURES)
        if (factory.nextObject() != null) throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        // The reader's own account of where the block ended: nothing but blank space may follow.
        if (input.readBytes().any { it.toInt().toChar() !in " \t\r\n" }) throw UnsupportedMessageException(UNSIGNED_CONTENT)
        val signature = signatures[0].requireSupported()
        val keyId = signature.hashedSubPackets?.issuerFingerprint?.keyID
            ?: signature.keyID.takeUnless { it == 0L }
            ?: throw UnsupportedMessageException(UNSUPPORTED_FORMAT)

        val signed = bout.toByteArray()
        return verifiedSigner(signature, keyId, { id -> signerCandidates(certificate, id) }, ::NotSignedBySelectedKeyException) {
            // read the input, making sure we ignore the last newline.
            val sigIn = ByteArrayInputStream(signed)
            val line = ByteArrayOutputStream()
            var ahead = readInputLine(line, sigIn)
            processLine(it, line.toByteArray())
            while (ahead != -1) {
                ahead = readInputLine(line, ahead, sigIn)
                it.update('\r'.code.toByte())
                it.update('\n'.code.toByte())
                processLine(it, line.toByteArray())
            }
        }
    }

    /**
     * Refuse anything but one cleartext-signed block, blank space around it aside.
     *
     * One status is reported for the whole input, and the armor reader is lenient in ways that let
     * text ride along unsigned: it skips whatever precedes the header, takes any line among the
     * block's headers, ends the signature at any line that starts with a dash, and never looks past
     * that line. So the shape is checked here, line by line and more strictly than the reader:
     * only `Hash` headers on the signed block, dash-led text lines escaped, a signature block of
     * armor headers and base64, then the footer as the last line. Line breaks are the reader's.
     *
     * Armor headers of the signature block stay unsigned, as they are for every OpenPGP reader:
     * this app's own signatures carry a `Version` line, so they cannot be refused outright. They
     * are held to the format's keys and a short value. The cure is to show only the signed text.
     */
    private fun requireOneSignedBlock(message: ByteArray) {
        fun refuse(): Nothing = throw UnsupportedMessageException(UNSIGNED_CONTENT)
        fun String.bare() = trimEnd(' ', '\t')

        val lines = message.toString(Charsets.ISO_8859_1).trim { it in " \t\r\n" }.split("\r\n", "\n", "\r")
        var at = 0
        fun line(): String = lines.getOrNull(at) ?: refuse()

        if (line().bare() != CLEAR_SIGNED_HEADER) refuse()
        at++
        while (line() != "") {
            if (!CLEAR_SIGNED_ARMOR_HEADER.matches(line().bare())) refuse()
            at++
        }
        at++
        while (line().bare() != CLEAR_SIGNATURE_HEADER) {
            if (line().startsWith('-') && !line().startsWith("- ")) refuse()
            at++
        }
        at++
        while (line() != "") {
            if (!SIGNATURE_ARMOR_HEADER.matches(line())) refuse()
            at++
        }
        at++
        while (BASE64_LINE.matches(line().bare())) at++
        if (at != lines.lastIndex || line().bare() != CLEAR_SIGNATURE_FOOTER) refuse()
    }

    private fun ByteArray.toHex(): String = joinToString("") { ((it.toInt() and 0xff)).toString(16).padStart(2, '0') }

    fun sign(message: ByteArray, secretKey: PGPSecretKey, secretPwd: String, armor: Boolean, digestName: String = "SHA256"): ByteArray {
        val out = ByteArrayOutputStream()
        val digest: Int = when (digestName) {
            "SHA256" -> PGPUtil.SHA256
            "SHA384" -> PGPUtil.SHA384
            "SHA512" -> PGPUtil.SHA512
            else -> PGPUtil.SHA256
        }

        val theOut = if (armor) ArmoredOutputStream(out) else out
        val pgpPrivKey = unlocking {
            secretKey.extractPrivateKey(
                JcePBESecretKeyDecryptorBuilder().setProvider(BOUNCY_PROVIDER).build(secretPwd.toCharArray())
            )
        }
        val sGen = PGPSignatureGenerator(
            JcaPGPContentSignerBuilder(secretKey.publicKey.algorithm, digest)
                .setProvider(BOUNCY_PROVIDER),
            secretKey.publicKey,
        )
        sGen.init(PGPSignature.BINARY_DOCUMENT, pgpPrivKey)
        val it: Iterator<*> = secretKey.publicKey.userIDs
        if (it.hasNext()) {
            val spGen = PGPSignatureSubpacketGenerator()
            spGen.addSignerUserID(false, it.next() as String?)
            sGen.setHashedSubpackets(spGen.generate())
        }
        val cGen = PGPCompressedDataGenerator(PGPCompressedData.ZLIB)
        val bOut = BCPGOutputStream(cGen.open(theOut))
        sGen.generateOnePassVersion(false).encode(bOut)
        val lGen = PGPLiteralDataGenerator()
        val lOut = lGen.open(bOut, PGPLiteralData.BINARY, "filename", Date(), ByteArray(4096))
        val fIn: InputStream = ByteArrayInputStream(message)
        var ch: Int
        while (fIn.read().also { ch = it } >= 0) {
            lOut.write(ch)
            sGen.update(ch.toByte())
        }
        lGen.close()
        sGen.generate().encode(bOut)
        cGen.close()
        theOut.close()
        return out.toByteArray()
    }

    fun verifySignature(signatureData: ByteArray, publicKeyPath: String): Boolean {
        val decoderStream = PGPUtil.getDecoderStream(ByteArrayInputStream(signatureData))
        var plainFact = PGPObjectFactory(decoderStream, BcKeyFingerprintCalculator())

        var message: Any?
        var onePassSignatureList: PGPOnePassSignatureList? = null
        var signatureList: PGPSignatureList? = null
        var compressedData: PGPCompressedData

        message = plainFact.nextObject()

        val actualOutput = ByteArrayOutputStream()
        while (message != null) {
            if (message is PGPCompressedData) {
                compressedData = message
                plainFact = PGPObjectFactory(compressedData.dataStream, JcaKeyFingerprintCalculator())
                message = plainFact.nextObject()
            }
            when (message) {
                is PGPLiteralData -> Streams.pipeAll(message.inputStream, actualOutput)
                is PGPOnePassSignatureList -> onePassSignatureList = message
                is PGPSignatureList -> signatureList = message
                else -> throw PGPException("message unknown message type.")
            }
            message = plainFact.nextObject()
        }
        actualOutput.close()
        val output = actualOutput.toByteArray()

        // verify signature
        if (onePassSignatureList == null || signatureList == null) {
            return false
        }

        for (i in 0 until onePassSignatureList.size()) {
            val ops = onePassSignatureList[i]
            val publicKey = PgpKeys.findPublicKeyById(publicKeyPath, ops.keyID)
            if (publicKey == null) {
                return false
            }
            ops.init(JcaPGPContentVerifierBuilderProvider().setProvider(BOUNCY_PROVIDER), publicKey)
            ops.update(output)
            val signature = signatureList[i]
            if (!ops.verify(signature)) {
                return false
            }
        }

        return true
    }

    fun signAndEncrypt(
        message: ByteArray,
        secretKey: PGPSecretKey,
        secretPwd: String,
        publicKey: PGPPublicKey,
        armored: Boolean
    ): ByteArray {
        return try {
            val out = ByteArrayOutputStream()
            val encryptedDataGenerator = PGPEncryptedDataGenerator(
                JcePGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256)
                    .setWithIntegrityPacket(true)
                    .setSecureRandom(SecureRandom())
                    .setProvider(BOUNCY_PROVIDER)
            )
            encryptedDataGenerator.addMethod(
                JcePublicKeyKeyEncryptionMethodGenerator(publicKey)
                    .setSecureRandom(SecureRandom())
                    .setProvider(BOUNCY_PROVIDER)
            )
            val theOut = if (armored) ArmoredOutputStream(out) else out
            val encryptedOut = encryptedDataGenerator.open(theOut, ByteArray(4096))
            val compressedDataGenerator = PGPCompressedDataGenerator(CompressionAlgorithmTags.ZIP)
            val compressedOut = compressedDataGenerator.open(encryptedOut, ByteArray(4096))
            val privateKey = unlocking {
                secretKey.extractPrivateKey(
                    JcePBESecretKeyDecryptorBuilder().setProvider(BOUNCY_PROVIDER).build(secretPwd.toCharArray())
                )
            }
            val signatureGenerator = PGPSignatureGenerator(
                JcaPGPContentSignerBuilder(secretKey.publicKey.algorithm, HashAlgorithmTags.SHA512)
                    .setProvider(BOUNCY_PROVIDER),
                secretKey.publicKey,
            )
            signatureGenerator.init(PGPSignature.BINARY_DOCUMENT, privateKey)
            val userIds = secretKey.publicKey.userIDs
            if (userIds.hasNext()) {
                val spGen = PGPSignatureSubpacketGenerator()
                spGen.addSignerUserID(false, userIds.next())
                signatureGenerator.setHashedSubpackets(spGen.generate())
            }
            signatureGenerator.generateOnePassVersion(false).encode(compressedOut)
            val literalDataGenerator = PGPLiteralDataGenerator()
            val literalOut: OutputStream = literalDataGenerator
                .open(compressedOut, PGPLiteralData.BINARY, "filename", Date(), ByteArray(4096))

            val inputStream = ByteArrayInputStream(message)
            val buf = ByteArray(4096)
            var len: Int
            while (inputStream.read(buf).also { len = it } > 0) {
                literalOut.write(buf, 0, len)
                signatureGenerator.update(buf, 0, len)
            }
            inputStream.close()
            literalDataGenerator.close()
            signatureGenerator.generate().encode(compressedOut)
            compressedDataGenerator.close()
            encryptedDataGenerator.close()
            theOut.close()
            out.toByteArray()
        } catch (e: Exception) {
            throw PGPException("Error in signAndEncrypt", e)
        }
    }

    class SignerCandidate internal constructor(
        val ring: PGPPublicKeyRing,
        val key: PGPPublicKey,
        internal val primaryCopies: List<PGPPublicKey>,
    ) {
        constructor(ring: PGPPublicKeyRing, key: PGPPublicKey) : this(ring, key, listOf(ring.publicKey))
    }

    internal fun signerCandidates(certificates: List<PGPPublicKeyRing>, keyId: Long): List<SignerCandidate> = buildList {
        // A primary revocation can arrive in a copy that predates the signing subkey.
        for (copies in certificates.groupBy { it.publicKey.fingerprint.toHex() }.values) {
            val primaries = copies.map { it.publicKey }
            val matches = copies.flatMap { ring ->
                ring.publicKeys.asSequence().filter { it.keyID == keyId }.map { SignerCandidate(ring, it, primaries) }
            }
            // A revocation-only occurrence is not a candidate, but it joins any other copy of its key.
            val offered = matches.filterNot { it.key.isRevocationOnly() }.map { it.key.fingerprint.toHex() }.toSet()
            addAll(matches.filter { it.key.fingerprint.toHex() in offered })
        }
    }

    class DecryptedMessage(val bytes: ByteArray, val signature: PgpSignatureStatus)

    fun decryptAndVerify(
        encryptedMessage: ByteArray,
        secretKeyRing: PGPSecretKeyRing,
        secretPwd: String,
        signerLookup: (Long) -> List<SignerCandidate>,
    ): DecryptedMessage {
        val buffer = ByteArrayOutputStream()
        val packets = readPgpMessage(encryptedMessage.inputStream(), buffer, secretKeyRing, secretPwd, allowPbe = false)
        val signature = packets.documentSignature()
        val issuer = signature.hashedSubPackets?.issuerFingerprint
        val keyId = issuer?.keyID ?: signature.keyID.takeUnless { it == 0L } ?: packets.onePass.singleOrNull()?.keyID
            ?: throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        val bytes = buffer.toByteArray()
        val verified = verifiedSigner(signature, keyId, signerLookup, ::SignerKeyNotFoundException) { it.update(bytes) }
        return DecryptedMessage(bytes, verified)
    }

    /**
     * The one eligible signer under [signerLookup] whose key verifies [signature] over what [feed]
     * supplies, checked for binding, revocation and expiry as of the signing time. Shared by
     * decrypt-and-verify and clear-sign verification. [missing] reports a lookup that finds nothing.
     */
    private fun verifiedSigner(
        signature: PGPSignature,
        keyId: Long,
        signerLookup: (Long) -> List<SignerCandidate>,
        missing: (Long) -> Exception,
        feed: (PGPSignature) -> Unit,
    ): PgpSignatureStatus.Verified {
        val issuer = signature.hashedSubPackets?.issuerFingerprint
        val candidates = signerLookup(keyId)
            .filter { issuer == null || it.key.hasFingerprint(issuer.fingerprint) }
        if (candidates.isEmpty()) throw missing(keyId)

        // Keep the copies for revocations and expiry, but verify the document just once per key pair.
        val groups = candidates.groupBy { it.ring.publicKey.fingerprint.toHex() to it.key.fingerprint.toHex() }
        val verifiedAt = System.currentTimeMillis()
        val eligible = groups.values.mapNotNull { copies ->
            val primaries = copies.asSequence().flatMap { it.primaryCopies.asSequence() }.distinct().toList()
            eligibleKey(primaries, copies.map { it.key }, signing = true, signature.creationTime.time, verifiedAt)
        }
        if (eligible.isEmpty()) throw SignerKeyInvalidException(Reason.INVALID_BINDING)

        val matches = eligible.filter { signer ->
            // init builds a fresh verifier and resets the canonical-text line ending state.
            verifyWith(signer.key, signature) {
                feed(this)
                verify()
            }
        }.distinctBy { it.primary.fingerprint.toHex() }
        if (matches.isEmpty()) throw SignatureMismatchException()
        val signer = matches.singleOrNull() ?: throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        signer.checkValidity(signature, verifiedAt)
        val primary = signer.primary
        return PgpSignatureStatus.Verified(
            primaryFingerprint = primary.fingerprint.toHex().uppercase(),
            signingKeyId = signer.key.keyID,
            userId = primary.userIDs.asSequence().firstOrNull()?.safeLabel(),
        )
    }

    private val supportedCriticalTags = setOf(
        SignatureSubpacketTags.CREATION_TIME,
        SignatureSubpacketTags.ISSUER_KEY_ID,
        SignatureSubpacketTags.ISSUER_FINGERPRINT,
        SignatureSubpacketTags.SIGNER_USER_ID,
    )

    private fun MessageSignatures.documentSignature(): PGPSignature {
        val count = leading.size + trailing.size
        if (count == 0 && onePass.isEmpty()) throw MessageNotSignedException()
        if (count > 1 || onePass.size > 1) throw UnsupportedMessageException(MULTIPLE_SIGNATURES)
        val signature = when {
            onePass.isEmpty() && leading.size == 1 -> leading.single()
            onePass.size == 1 && !lateOnePass && trailing.size == 1 -> trailing.single()
            else -> throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        }
        onePass.singleOrNull()?.let { header ->
            if (header.signatureType != signature.signatureType ||
                header.hashAlgorithm != signature.hashAlgorithm ||
                header.keyAlgorithm != signature.keyAlgorithm
            ) throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        }
        return signature.requireSupported()
    }

    /** The document-signature policy both verification paths apply. */
    private fun PGPSignature.requireSupported(): PGPSignature {
        if (signatureType != PGPSignature.BINARY_DOCUMENT &&
            signatureType != PGPSignature.CANONICAL_TEXT_DOCUMENT
        ) throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        when (hashAlgorithm) {
            HashAlgorithmTags.MD5, HashAlgorithmTags.SHA1, HashAlgorithmTags.RIPEMD160 ->
                throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        }
        if (hashedSubPackets?.criticalTags?.any { it !in supportedCriticalTags } == true) {
            throw UnsupportedMessageException(UNSUPPORTED_FORMAT)
        }
        return this
    }

    private class EligibleKey(
        val primaries: List<PGPPublicKey>,
        val keys: List<PGPPublicKey>,
        val bindings: List<PGPSignature>,
        val verifiedBindings: List<PGPSignature> = bindings,
    ) {
        val primary = primaries.first()
        val key = keys.first()
    }

    private fun eligibleKey(
        primaries: List<PGPPublicKey>,
        keys: List<PGPPublicKey>,
        signing: Boolean,
        at: Long,
        verifiedAt: Long? = null,
    ): EligibleKey? {
        val primary = primaries.first()
        val key = keys.first()
        if (key.isMasterKey) {
            return if (key.hasFingerprint(primary.fingerprint)) EligibleKey(primaries, keys, emptyList()) else null
        }

        // RFC 9580 §5.2.3.10 replaces the whole binding, even if the new one omits flags.
        // It then grants no explicit usage. Only a wholly flagless ring gets legacy fallback.
        val verified = keys.asSequence()
            .flatMap { it.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence() }
            .filter { binding -> verifyWith(primary, binding) { verifyCertification(primary, key) } }
            .toList()
        val bindingTime = verified.referenceTime(at, verifiedAt)
        val bindings = verified.filter { it.liveAt(bindingTime, verifiedAt) }.newest()
        if (bindings.isEmpty()) return null
        val eligible = EligibleKey(primaries, keys, bindings, verified)
        if (!signing) return eligible
        val bound = bindings.any { binding ->
            sequenceOf(binding.hashedSubPackets, binding.unhashedSubPackets).filterNotNull().any area@{ area ->
                val embedded = try {
                    area.embeddedSignatures
                } catch (_: PGPException) {
                    // A malformed back signature cannot vouch for this binding.
                    return@area false
                }
                embedded.any { back ->
                    back.signatureType == PGPSignature.PRIMARYKEY_BINDING && back.liveAt(bindingTime, verifiedAt) &&
                        verifyWith(key, back) { verifyCertification(primary, key) }
                }
            }
        }
        return if (bound) eligible else null
    }

    /**
     * The equally recent flag sets in force. Null disqualifies the key even on a legacy ring.
     * Empty means no explicit usage.
     */
    internal fun verifiedUsageNow(
        copies: List<PGPPublicKeyRing>,
        key: PGPPublicKey,
        signing: Boolean,
        now: Long,
    ): List<Int>? {
        val primaries = copies.map { it.publicKey }
        val keys = copies.flatMap { copy -> copy.publicKeys.asSequence().filter { it.hasFingerprint(key.fingerprint) } }
        val selected = eligibleKey(primaries, keys, signing, now) ?: return null
        val certifications = try {
            selected.checkKeyValidity(now)
        } catch (_: SignerKeyInvalidException) {
            return null
        }
        // Resolve supersession per object first. Adding a different ID with no flags
        // leaves explicit permissions on the original ID or direct-key signature intact.
        val permissions = if (key.isMasterKey) {
            certifications.filter { it.hasKeyFlags() }.newest()
        } else {
            selected.bindings
        }
        // Equally recent, conflicting copies only grant permissions they agree on.
        return permissions.map { it.hashedSubPackets?.keyFlags ?: 0 }
    }

    private fun List<PGPSignature>.referenceTime(at: Long, verifiedAt: Long?): Long {
        if (verifiedAt == null || any { it.creationTime.time <= at }) return at
        // For interoperability with certificates that replace old signatures on renewal,
        // accept a live replacement only when history is missing. It cannot prove that
        // the key was authorized when the document was signed.
        return verifiedAt
    }

    private fun PGPSignature.liveAt(at: Long, verifiedAt: Long?): Boolean {
        if (creationTime.time > at || (verifiedAt != null && creationTime.time > verifiedAt)) return false
        val lifetime = hashedSubPackets?.signatureExpirationTime ?: 0L
        return lifetime == 0L || at < creationTime.time + lifetime * 1000L
    }

    private fun List<PGPSignature>.newest(): List<PGPSignature> {
        val newest = maxOfOrNull { it.creationTime.time } ?: return emptyList()
        return filter { it.creationTime.time == newest }
    }

    private fun EligibleKey.checkKeyValidity(at: Long, verifiedAt: Long? = null): List<PGPSignature> {
        for (copy in primaries) {
            for (revocation in copy.getSignaturesOfType(PGPSignature.KEY_REVOCATION)) {
                if (verifyWith(primary, revocation) { verifyCertification(primary) }) {
                    throw SignerKeyInvalidException(Reason.REVOKED)
                }
            }
        }
        if (!key.isMasterKey) {
            for (copy in keys) {
                for (revocation in copy.getSignaturesOfType(PGPSignature.SUBKEY_REVOCATION)) {
                    if (verifyWith(primary, revocation) { verifyCertification(primary, key) }) {
                        throw SignerKeyInvalidException(Reason.REVOKED)
                    }
                }
            }
        }

        if (primaries.any { at < it.creationTime.time } || keys.any { at < it.creationTime.time }) {
            throw SignerKeyInvalidException(Reason.BEFORE_KEY_CREATION)
        }
        // A new user ID cannot cancel expiry on a different ID or on the key itself.
        // A newer certification of the same object can explicitly replace its old lifetime.
        val histories = primaries.certificationHistories().values
        // A user ID added after signing cannot cover a known gap in the primary's certification history.
        val reference = if (verifiedAt == null) at else histories.flatten().referenceTime(at, verifiedAt)
        val certifications = histories.flatMap { history ->
            history.filter { it.liveAt(reference, verifiedAt) }.newest()
        }
        if (histories.isNotEmpty() && certifications.isEmpty()) {
            throw SignerKeyInvalidException(Reason.SIGNATURE_EXPIRED)
        }
        // A v4 or later primary is valid only through a verified self-certification. v3 keys predate them.
        if (histories.isEmpty() && primary.version > PublicKeyPacket.VERSION_3) {
            throw SignerKeyInvalidException(Reason.INVALID_BINDING)
        }
        if (primaries.any { it.expiredAt(at, certifications) } || keys.any { it.expiredAt(at, bindings) }) {
            throw SignerKeyInvalidException(Reason.KEY_EXPIRED)
        }
        // Retain verification's previous cutoff too. A later certificate can report that
        // the signer had already expired on the date claimed by the document. Only signatures
        // still live at verification state the current certificate.
        if (verifiedAt != null) {
            val latest = histories.flatMap { history -> history.filter { it.liveAt(verifiedAt, verifiedAt) }.newest() }
            val latestBindings = verifiedBindings.filter { it.liveAt(verifiedAt, verifiedAt) }.newest()
            if (primary.expiredAt(at, latest) || key.expiredAt(at, latestBindings)) {
                throw SignerKeyInvalidException(Reason.KEY_EXPIRED)
            }
        }
        return certifications
    }

    private fun EligibleKey.checkValidity(signature: PGPSignature, verifiedAt: Long) {
        val signedAt = signature.creationTime.time
        checkKeyValidity(signedAt, verifiedAt)
        val lifetime = signature.hashedSubPackets?.signatureExpirationTime ?: 0L
        if (lifetime > 0 && verifiedAt >= signedAt + lifetime * 1000L) {
            throw SignerKeyInvalidException(Reason.SIGNATURE_EXPIRED)
        }
    }

    // Group by exact raw user ID, user attribute, or null for a direct-key signature.
    internal class SelfCertification(val subject: Any?, val signature: PGPSignature)

    internal fun PGPPublicKey.selfCertifications(): Sequence<SelfCertification> =
        listOf(this).certificationHistories().asSequence().flatMap { (subject, history) ->
            history.map { SelfCertification(subject, it) }
        }

    // Resolve revocation across all copies so a stale copy cannot restore an ID's flags or expiry.
    private fun List<PGPPublicKey>.certificationHistories(): Map<Any?, List<PGPSignature>> =
        asSequence().flatMap { it.verifiedSelfSignatures() }
            .groupBy({ it.subject }, { it.signature })
            .filterValues { history -> history.newest().none { it.signatureType == PGPSignature.CERTIFICATION_REVOCATION } }
            .mapValues { (_, history) -> history.filterNot { it.signatureType == PGPSignature.CERTIFICATION_REVOCATION } }

    private fun PGPPublicKey.verifiedSelfSignatures(): Sequence<SelfCertification> = sequence {
        val primary = this@verifiedSelfSignatures
        fun Iterator<PGPSignature>.verified(verifies: PGPSignature.() -> Boolean) =
            asSequence().filter {
                (it.isCertification() || it.signatureType == PGPSignature.CERTIFICATION_REVOCATION) && verifyWith(primary, it, verifies)
            }
        // Raw ids preserve the exact bytes covered by the certification.
        for (id in primary.rawUserIDs) {
            for (cert in primary.getSignaturesForID(id).verified { verifyCertification(id, primary) }) {
                yield(SelfCertification(id.toHexString(), cert))
            }
        }
        for (attribute in primary.userAttributes) {
            for (cert in primary.getSignaturesForUserAttribute(attribute).verified { verifyCertification(attribute, primary) }) {
                yield(SelfCertification(attribute, cert))
            }
        }
        for (direct in primary.getSignaturesOfType(PGPSignature.DIRECT_KEY)) {
            if (verifyWith(primary, direct) { verifyCertification(primary) }) yield(SelfCertification(null, direct))
        }
    }

    /** Seconds from creation to the primary's expiry under its live self-certifications, or 0. */
    internal fun PGPPublicKey.keyLifetimeSeconds(now: Long): Long =
        listOf(this).certificationHistories().values
            .flatMap { history -> history.filter { it.liveAt(now, null) }.newest() }
            .mapNotNull { it.hashedSubPackets?.keyExpirationTime?.takeIf { seconds -> seconds > 0 } }
            .minOrNull() ?: 0L

    private fun PGPPublicKey.expiredAt(time: Long, current: List<PGPSignature>): Boolean {
        fun expired(seconds: Long) = seconds > 0 && time >= creationTime.time + seconds * 1000L
        if (version <= 3 && expired(validSeconds)) return true
        return current.any { expired(it.hashedSubPackets?.keyExpirationTime ?: 0L) }
    }

    internal inline fun verifyWith(key: PGPPublicKey, signature: PGPSignature, check: PGPSignature.() -> Boolean): Boolean =
        try {
            signature.init(JcaPGPContentVerifierBuilderProvider().setProvider(BOUNCY_PROVIDER), key)
            signature.check()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // An incompatible key or malformed binding must not stop the search at this candidate.
            false
        }

    private const val MAX_USER_ID_LENGTH = 256
    private const val CLEAR_SIGNED_HEADER = "-----BEGIN PGP SIGNED MESSAGE-----"
    private const val CLEAR_SIGNATURE_FOOTER = "-----END PGP SIGNATURE-----"
    private const val CLEAR_SIGNATURE_HEADER = "-----BEGIN PGP SIGNATURE-----"
    private const val HASH_NAME = "(?:MD5|SHA1|RIPEMD160|SHA224|SHA256|SHA384|SHA512|SHA3-256|SHA3-512)"
    private val CLEAR_SIGNED_ARMOR_HEADER = Regex("Hash: $HASH_NAME(?: ?, ?$HASH_NAME)*")

    // The keys the format defines, with a value too short to carry a message of its own.
    private val SIGNATURE_ARMOR_HEADER = Regex("(?:Version|Comment|Charset|MessageID): [\\x20-\\x7E]{1,80}")
    private val BASE64_LINE = Regex("[A-Za-z0-9+/=]+")

    private fun String.safeLabel(): String {
        // A key's own label must not introduce extra lines or directional overrides in the notice.
        val label = filterNot {
            it.isISOControl() || it.category == CharCategory.FORMAT ||
                it.category == CharCategory.LINE_SEPARATOR || it.category == CharCategory.PARAGRAPH_SEPARATOR
        }.take(MAX_USER_ID_LENGTH)
        return label.dropLastWhile { it.isHighSurrogate() }
    }

    fun createSignature(
        fileName: String,
        secretKeyPath: String,
        out: OutputStream?,
        pass: CharArray?,
        armor: Boolean
    ): ByteArray {
        val pgpSecKey: PGPSecretKey = PgpKeys.readSecretKey(secretKeyPath)
        val pgpPrivKey: PGPPrivateKey = unlocking {
            pgpSecKey.extractPrivateKey(JcePBESecretKeyDecryptorBuilder().setProvider(BOUNCY_PROVIDER).build(pass))
        }
        val sGen = PGPSignatureGenerator(
            JcaPGPContentSignerBuilder(pgpSecKey.publicKey.algorithm, HashAlgorithmTags.SHA256).setProvider(BOUNCY_PROVIDER),
            pgpSecKey.publicKey,
        )
        sGen.init(PGPSignature.BINARY_DOCUMENT, pgpPrivKey)
        val byteOut = ByteArrayOutputStream()
        val aOut = ArmoredOutputStream(byteOut)
        val bOut = BCPGOutputStream(byteOut)
        val fIn: InputStream = BufferedInputStream(FileInputStream(fileName))
        var ch: Int
        while (fIn.read().also { ch = it } >= 0) {
            sGen.update(ch.toByte())
        }
        aOut.endClearText()
        fIn.close()
        sGen.generate().encode(bOut)
        if (armor) {
            aOut.close()
        }
        return byteOut.toByteArray()
    }

    fun extractContentFromClearSign(signedMessage: ByteArray): ByteArray {
        return try {
            val aIn = ArmoredInputStream(ByteArrayInputStream(signedMessage))
            val bout = ByteArrayOutputStream()

            //
            // write out signed section using the local line separator.
            // note: trailing white space needs to be removed from the end of
            // each line RFC 4880 Section 7.1
            //
            val lineOut = ByteArrayOutputStream()
            val isFirstLineText: Boolean = aIn.isClearText
            var lookAhead: Int = readInputLine(lineOut, aIn)
            if (lookAhead != -1 && isFirstLineText) {
                bout.write(lineOut.toByteArray())
                while (lookAhead != -1 && aIn.isClearText) {
                    lookAhead = readInputLine(lineOut, lookAhead, aIn)
                    bout.write(lineOut.toByteArray())
                }
            }
            bout.toByteArray()
        } catch (ex: Exception) {
            throw PGPException("", ex)
        }
    }

    fun createDetachedSignature(secretKey: PGPSecretKey, password: CharArray, data: ByteArray): ByteArray {
        val bOut = ByteArrayOutputStream()
        val aOut = ArmoredOutputStream(bOut)

        val sGen = PGPSignatureGenerator(
            JcaPGPContentSignerBuilder(secretKey.publicKey.algorithm, PGPUtil.SHA256).setProvider(BOUNCY_PROVIDER),
            secretKey.publicKey,
        )
        val pgpPrivKey = unlocking {
            secretKey.extractPrivateKey(
                JcePBESecretKeyDecryptorBuilder().setProvider(BOUNCY_PROVIDER).build(password)
            )
        }
        sGen.init(PGPSignature.BINARY_DOCUMENT, pgpPrivKey)
        for (i in data.indices) {
            sGen.update(data[i])
        }

        val bcpOut = BCPGOutputStream(aOut)
        sGen.generate().encode(bcpOut)
        aOut.close()
        return bOut.toByteArray()
    }

    fun verifyDetachedSignature(verifyingKey: PGPPublicKey, pgpSignature: ByteArray): Boolean {
        val decoderStream = PGPUtil.getDecoderStream(ByteArrayInputStream(pgpSignature))
        val pgpFact = PGPObjectFactory(decoderStream, BcKeyFingerprintCalculator())

//        val pgpFact = PGPObjectFactory(pgpSignature)
        val sigList = pgpFact.nextObject() as PGPSignatureList
        val sig = sigList[0]
        sig.init(JcaPGPContentVerifierBuilderProvider().setProvider(BOUNCY_PROVIDER), verifyingKey)
        // sig.update(data)
        return sig.verify()
    }

    fun gpgDecrypt(inputStream: InputStream, out: OutputStream, keyIn: InputStream, passwd: CharArray): InputStream? {
        val factory = PGPObjectFactory(
            PGPUtil.getDecoderStream(inputStream),
            BcKeyFingerprintCalculator()
        )
        return nextDecryptedStream(factory, out, keyIn, passwd)
    }

    private fun nextDecryptedStream(factory: PGPObjectFactory, out: OutputStream, keyIn: InputStream, passwd: CharArray): InputStream? {
        var pgpObj: Any
        while (factory.nextObject().also { pgpObj = it } != null) { // NOPMD
            when (pgpObj) {
                is PGPEncryptedDataList -> {
                    val enc = pgpObj as PGPEncryptedDataList
                    val encryptedDataObjects: Iterator<*> = enc.encryptedDataObjects
                    if (!encryptedDataObjects.hasNext()) {
                        throw PGPException("Decryption failed - No encrypted data found!")
                    }

                    val privateKey: PGPPrivateKey? = null
                    var sKey: PGPPrivateKey? = null
                    var pbe: PGPPublicKeyEncryptedData? = null
                    while (sKey == null && encryptedDataObjects.hasNext()) {
                        pbe = encryptedDataObjects.next() as PGPPublicKeyEncryptedData
                        sKey = PgpKeys.findSecretKey(keyIn, pbe.keyIdentifier.keyId, passwd)
                    }

                    requireNotNull(sKey) { "Secret key for message not found." }

                    // decrypt the data
                    val plainText: InputStream = pbe!! // NOPMD: CloseResource
                        .getDataStream(BcPublicKeyDataDecryptorFactory(privateKey)) // NOPMD: AvoidInstantiatingObjectsInLoops
                    val nextFactory = PGPObjectFactory(
                        plainText,
                        BcKeyFingerprintCalculator()
                    ) // NOPMD: AvoidInstantiatingObjectsInLoops
                    return nextDecryptedStream(nextFactory, out, keyIn, passwd)
                }
                is PGPCompressedData -> {
                    val nextFactory = PGPObjectFactory(
                        (pgpObj as PGPCompressedData).dataStream, BcKeyFingerprintCalculator()
                    )
                    return nextDecryptedStream(nextFactory, out, keyIn, passwd) // NOPMD: OnlyOneReturn
                }
                is PGPOnePassSignatureList -> {
                    //                if (signatureValidationStrategy.isRequireSignatureCheck()) {
                    //                    state.setSignatureFactory(factory)
                    //
                    //                    // verify the signature
                    //                    val onePassSignatures = pgpObj as PGPOnePassSignatureList
                    //                    for (signature: PGPOnePassSignature in onePassSignatures) {
                    //                        val pubKey: PGPPublicKey = config.getPublicKeyRings()
                    //                            .getPublicKey(signature.getKeyID())
                    //                        val isHavePublicKeyForSignatureInKeyring = pubKey != null
                    //                        if (isHavePublicKeyForSignatureInKeyring) {
                    //                            signature.init(pgpContentVerifierBuilderProvider, pubKey)
                    //                            state.addSignature(signature)
                    //                        } else {
                    // //                            LOGGER.info(
                    // //                                "Found signature but public key '0x{}' was not found in the keyring.",
                    // //                                java.lang.Long.toHexString(signature.getKeyID())
                    // //                            )
                    //                        }
                    //                    }
                    //                    if (!state.hasVerifiableSignatures()) {
                    //                        throw PGPException(
                    //                            (
                    //                                "Signature checking is required but none of the public keys used to sign the data "
                    //                                    + "were found in the keyring'!")
                    //                        )
                    //                    }
                    //                } else {
                    //                    // LOGGER.trace("Signature check disabled - ignoring contained signature")
                    //                }
                }
                is PGPLiteralData -> {
                    // LOGGER.trace("Found instance of PGPLiteralData")
                    val literalDataInputStream = (pgpObj as PGPLiteralData).inputStream
//                        return if (signatureValidationStrategy.isRequireSignatureCheck()) {
//                            if (!state.hasVerifiableSignatures()) {
//                                throw PGPException("Signature checking is required but message was not signed!")
//                            }
//                            MDCValidatingInputStream(
//                                SignatureValidatingInputStream(
//                                    literalDataInputStream,
//                                    state, signatureValidationStrategy
//                                ), pbe
//                            ) // NOPMD: OnlyOneReturn
//                        } else {
//                            MDCValidatingInputStream(literalDataInputStream, pbe) // NOPMD: OnlyOneReturn
//                        }
                }
                else -> { // keep on searching...
                    //                if (LOGGER.isTraceEnabled()) {
                    //                    LOGGER.trace("Skipping pgp Object of Type {}", pgpObj.javaClass.simpleName)
                    //                }
                }
            }
        }
        throw PGPException("No data found")
    }
}
