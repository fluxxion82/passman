package ai.passman.repo.tls

import com.k2k.test.tls.SpkiPinning
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class TlsIdentityTest {

    // Replicates the fingerprint service format: SHA-256 of the public key DER, colon-separated
    // upper-case hex — this is what a peer stores for this device at pairing time.
    private fun peerFingerprint(publicKeyDer: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(publicKeyDer)
            .joinToString(":") { "%02X".format(it.toInt() and 0xFF) }

    private fun rsaKeyPair() =
        KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    @Test
    fun generatedCertPin_matchesNormalizedPeerFingerprint() {
        val kp = rsaKeyPair()
        val fingerprint = peerFingerprint(kp.public.encoded)

        val ks = TlsIdentity.buildSessionKeyStore(kp.private, kp.public, "pw".toCharArray())
        val cert = ks.getCertificate(TlsIdentity.ALIAS) as X509Certificate

        // The whole integration hinges on this: the TLS cert minted over the identity key pins to
        // exactly the fingerprint the peer already stored. Cross-checked against the transport's
        // own pin function so both modules agree byte-for-byte.
        assertEquals(TlsIdentity.fingerprintToPin(fingerprint), SpkiPinning.pinOf(cert))
    }

    @Test
    fun fingerprintToPin_stripsSeparatorsAndLowercases() {
        assertEquals("aabbcc0011", TlsIdentity.fingerprintToPin("AA:BB:CC:00:11"))
    }

    @Test
    fun certificateIsAcceptedByAPeerWhoseClockIsMinutesBehind() {
        val kp = rsaKeyPair()
        val cert = sessionCertificate(kp)
        val peerNow = Date(System.currentTimeMillis() - FIVE_MINUTES_MS)

        // checkValidity runs before the pin compare in SpkiPinningTrustManager, so a peer reading
        // this cert as not-yet-valid scores the whole device NotPeer instead of a pin mismatch.
        cert.checkValidity(peerNow)

        val fingerprint = peerFingerprint(kp.public.encoded)
        assertEquals(TlsIdentity.fingerprintToPin(fingerprint), SpkiPinning.pinOf(cert))
    }

    @Test
    fun certificateWindowOpensAYearBeforeTheCertificateIsMinted() {
        val cert = sessionCertificate(rsaKeyPair())

        val backdateMs = System.currentTimeMillis() - cert.notBefore.time
        assertTrue(
            backdateMs >= ONE_YEAR_MS,
            "a peer with a dead clock battery or the wrong time zone is years, not hours, behind; " +
                "backdate was ${backdateMs}ms",
        )
        assertFailsWith<CertificateNotYetValidException> {
            cert.checkValidity(Date(cert.notBefore.time - 1_000))
        }
    }

    @Test
    fun sessionKeyStore_holdsPrivateKeyUnderAlias() {
        val kp = rsaKeyPair()
        val ks = TlsIdentity.buildSessionKeyStore(kp.private, kp.public, "pw".toCharArray())
        assertTrue(ks.isKeyEntry(TlsIdentity.ALIAS))
        assertNotNull(ks.getKey(TlsIdentity.ALIAS, "pw".toCharArray()))
        assertEquals(1, ks.getCertificateChain(TlsIdentity.ALIAS).size)
    }

    private fun sessionCertificate(kp: KeyPair): X509Certificate =
        TlsIdentity.buildSessionKeyStore(kp.private, kp.public, "pw".toCharArray())
            .getCertificate(TlsIdentity.ALIAS) as X509Certificate

    private companion object {
        const val FIVE_MINUTES_MS = 5L * 60 * 1_000
        const val ONE_YEAR_MS = 365L * 24 * 60 * 60 * 1_000
    }
}
