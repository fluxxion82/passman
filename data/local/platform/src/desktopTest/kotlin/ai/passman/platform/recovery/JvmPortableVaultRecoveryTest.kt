package ai.passman.platform.recovery

import ai.passman.crypto.io.ArtifactDirectoryLock
import ai.passman.crypto.keyring.KeyFileEnvelope
import ai.passman.crypto.keyring.KeyFilePurpose
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.domain.settings.model.PortableVaultRecoveryFormat
import ai.passman.domain.settings.model.PortableVaultStatus
import ai.passman.keystore.LowPbePkcs12Writer
import ai.passman.keystore.Pkcs12Certificates
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.platform.crypto.SecureRandomService
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.vault.JvmPortableCmsVaultFormat
import ai.passman.platform.vault.LegacyVaultWriter
import ai.passman.platform.vault.VaultKind
import ai.passman.repo.Platform
import java.io.File
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.KeyPair
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.bouncycastle.jce.provider.BouncyCastleProvider

class JvmPortableVaultRecoveryTest {

    private val root = Files.createTempDirectory("portable-recovery-test").toFile()

    @AfterTest
    fun tearDown() {
        root.deleteRecursively()
    }

    @Test
    fun firstSealHoldsTheArtifactDirectoryLockWhileCreatingTheSecret() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            var observed = false
            val random = object : SecureRandomService {
                override fun nextBytes(size: Int): ByteArray {
                    observed = lockIsHeld(File(root, "keystore/work.lock"))
                    return ByteArray(size)
                }
            }
            val recovery = JvmPortableVaultRecovery(platform(root), random)
            JvmPortableCmsVaultFormat(recovery).seal("work", ByteArray(0), session)
            assertTrue(observed, "the recovery writer must hold the artifact-directory lock while it writes")
        } finally {
            session.destroy()
        }
    }

    @Test
    fun seal_forAUsernameWithASeparator_keepsItsLockFileOutOfTheBundledTree() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val recovery = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService())

            JvmPortableCmsVaultFormat(recovery).seal("team/a", ByteArray(0), session)

            val accountDir = File(root, "keystore/team/a")
            assertTrue(accountDir.isDirectory, "precondition: the account directory is the nested one")
            val strays = accountDir.walkTopDown().filter { it.name.endsWith(".lock") }.toList()
            assertTrue(
                strays.isEmpty(),
                "no lock file may sit inside the directory bundle() walks; found $strays",
            )
        } finally {
            session.destroy()
        }
    }

    @Test
    fun seal_racingTheFirstCreationYieldsOneAgreedSetOfMaterial() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val recovery = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService())
            val go = java.util.concurrent.CountDownLatch(1)
            val results = java.util.Collections.synchronizedList(mutableListOf<Result<String>>())

            val racers = (1..2).map {
                kotlin.concurrent.thread {
                    go.await()
                    results += runCatching {
                        val format = JvmPortableCmsVaultFormat(recovery)
                        val bytes = format.seal("racer", ByteArray(0), session)
                        assertContentEquals(ByteArray(0), format.open("racer", bytes, session))
                        recovery.access("racer", session).recoveryPassword
                    }
                }
            }
            go.countDown()
            racers.forEach { it.join(java.util.concurrent.TimeUnit.SECONDS.toMillis(120)) }

            assertEquals(2, results.size, "both callers must return")
            results.forEach { assertTrue(it.isSuccess, "neither caller may fail: ${it.exceptionOrNull()}") }
            assertEquals(
                results[0].getOrThrow(),
                results[1].getOrThrow(),
                "and both must see the same recovery material, not two different creations",
            )
        } finally {
            session.destroy()
        }
    }

    /** True when some code in this JVM currently holds the OS lock on [lockFile]. */
    private fun lockIsHeld(lockFile: File): Boolean {
        if (!lockFile.isFile) return false
        return try {
            java.nio.channels.FileChannel.open(
                lockFile.toPath(),
                java.nio.file.StandardOpenOption.WRITE,
            ).use { channel ->
                val lock = channel.tryLock()
                if (lock == null) true else { lock.release(); false }
            }
        } catch (_: java.nio.channels.OverlappingFileLockException) {
            true
        } catch (_: java.io.IOException) {
            false
        }
    }

    @Test
    fun sealCreatesAStableRecordWithoutP12OrCertificate() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val recovery = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService())

            assertFailsWith<IllegalStateException> { recovery.access("work", session) }
            assertFalse(File(root, "keystore/work").exists())
            JvmPortableCmsVaultFormat(recovery).seal("work", ByteArray(0), session)
            val first = recovery.access("work", session)
            val second = recovery.access("work", session)

            assertEquals(first, second)
            assertEquals(PortableVaultRecoveryFormat.Bip39English24, first.recoveryFormat)
            assertEquals(24, first.recoveryPassword.split(' ').size)
            assertTrue(Bip39RecoveryPhrase.isValid(first.recoveryPassword))
            assertNull(first.pkcs12Path)
            assertNull(first.certificatePath)
            assertNull(first.previousRecoveryPassword)
            assertFalse(File(root, "keystore/work/work.recovery.p12").exists())
            assertFalse(File(root, "keystore/work/work.recovery.crt").exists())
            assertTrue(File(root, "keystore/work/portable-recovery.pmk").isFile)
            assertEquals(3.toByte(), recovery.readRecord("work", session).version)
            assertEquals(
                File(root, "database/${"work".hashCode()}_encrypted_passman.database").absolutePath,
                first.vaultPath,
            )
        } finally {
            session.destroy()
        }
    }

    @Test
    fun opens_existing_versionOneBase64UrlRecoveryRecord() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val fixture = createLegacyFixture("legacy", session)

            val access = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService()).access(fixture.username, session)

            assertEquals(PortableVaultRecoveryFormat.LegacyBase64Url, access.recoveryFormat)
            assertEquals(fixture.password, access.recoveryPassword)
        } finally {
            session.destroy()
        }
    }

    @Test
    fun upgradeResealsTheVaultAndPreservesTheOriginalP12AndCertificate() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val writer = LegacyVaultWriter(root, "legacy")
            val password = writer.install(1, session)
            val p12 = writer.p12.readBytes()
            val certificate = writer.crt.readBytes()
            val storage = JvmPasswordDatabaseStorage(platform(root))
            val original = writer.seal("[]".encodeToByteArray())
            storage.create("legacy", original)
            val recovery = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService())
            val format = JvmPortableCmsVaultFormat(recovery)

            val upgrade = RecoveryUpgrade(recovery, format, storage)
            val proposal = upgrade.propose("legacy", session)
            upgrade.commit("legacy", session, proposal)
            val upgraded = recovery.access("legacy", session)
            assertEquals(PortableVaultStatus.Ready, upgraded.status)
            assertTrue(upgraded.recoveryPassword == proposal.phrase)
            assertEquals(password, upgraded.previousRecoveryPassword)

            assertEquals(PortableVaultRecoveryFormat.Bip39English24, upgraded.recoveryFormat)
            assertTrue(Bip39RecoveryPhrase.isValid(upgraded.recoveryPassword))
            val record = recovery.readRecord("legacy", session)
            assertEquals(3.toByte(), record.version)
            assertEquals(password, record.legacySecret)
            assertContentEquals(p12, writer.p12.readBytes())
            assertContentEquals(certificate, writer.crt.readBytes())
            assertTrue(openP12(writer.p12, password).isKeyEntry("passmanRecovery"))
            assertFailsWith<Exception> { openP12(writer.p12, upgraded.recoveryPassword) }
            assertEquals(VaultKind.Current, format.kind(storage.read("legacy")))
            assertContentEquals("[]".encodeToByteArray(), format.open("legacy", original, session))
            assertFalse(File(root, "keystore/legacy/portable-recovery.previous").exists())
        } finally {
            session.destroy()
        }
    }

    @Test
    fun restoresLegacyP12AfterAnInterruptedUpgradeBeforeOpeningIt() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val fixture = createLegacyFixture("interrupted", session)
            val profile = File(root, "keystore/${fixture.username}")
            val phrase = Bip39RecoveryPhrase.fromEntropy(ByteArray(32) { 1 })
            File(profile, "portable-recovery.previous").writeBytes(fixture.p12)
            File(profile, "${fixture.username}.recovery.p12").writeBytes(
                LowPbePkcs12Writer.encode(
                    "passmanRecovery",
                    fixture.keyPair.private,
                    listOf(fixture.certificate),
                    phrase.toCharArray(),
                ),
            )

            val recovery = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService())
            recovery.open(fixture.username, session)
            val access = recovery.access(fixture.username, session)

            assertEquals(PortableVaultRecoveryFormat.LegacyBase64Url, access.recoveryFormat)
            assertContentEquals(fixture.p12, File(assertNotNull(access.pkcs12Path)).readBytes())
            assertFalse(File(profile, "portable-recovery.previous").exists())
        } finally {
            session.destroy()
        }
    }

    @Test
    fun restoresPinnedPreviousForVersionTwoAndBothVersionThreePasswords() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val fixture = createLegacyFixture("work", session)
            val recovery = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService())
            val profile = File(root, "keystore/work")
            val previous = File(profile, "portable-recovery.previous")
            val live = File(profile, "work.recovery.p12")
            val phrase = List(23) { "abandon" }.plus("art").joinToString(" ")
            val phraseP12 = fixture.p12WithPassword(phrase)
            val pin = MessageDigest.getInstance("SHA-256").digest(fixture.certificate.encoded)
            val encodedPin = Base64.getEncoder().encodeToString(pin)

            fun restore(record: ByteArray, expected: ByteArray) {
                val sealed = installRecord(profile, record, session)
                previous.writeBytes(expected)
                live.writeBytes(byteArrayOf(0))

                recovery.open("work", session)
                val access = recovery.access("work", session)

                assertEquals(phrase, access.recoveryPassword)
                assertEquals(PortableVaultRecoveryFormat.Bip39English24, access.recoveryFormat)
                assertContentEquals(expected, live.readBytes())
                assertContentEquals(sealed, File(profile, "portable-recovery.pmk").readBytes())
                assertFalse(previous.exists())
            }

            val versionTwo = assertNotNull(javaClass.getResourceAsStream("/recovery/record-v2.bin"))
                .use { it.readBytes() }
            pin.copyInto(versionTwo, versionTwo.size - pin.size)
            restore(versionTwo, phraseP12)
            val current = RecoveryRecord("bip39-en-24-v1", phrase, legacyCertPin = encodedPin)
            restore(current.encodeV3(), phraseP12)
            val upgraded = RecoveryRecord("bip39-en-24-v1", phrase, fixture.password, encodedPin)
            restore(upgraded.encodeV3(), fixture.p12)
        } finally {
            session.destroy()
        }
    }

    @Test
    fun upgradeWithoutALiveVaultLeavesTheRecordAndP12Alone() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val fixture = createLegacyFixture("work", session)
            val profile = File(root, "keystore/work")
            val recovery = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService())
            val pin = MessageDigest.getInstance("SHA-256").digest(fixture.certificate.encoded)
            val encodedPin = Base64.getEncoder().encodeToString(pin)
            val record = RecoveryRecord("base64url-v1", fixture.password, legacyCertPin = encodedPin)
            val sealed = installRecord(profile, record.encodeV3(), session)
            assertEquals(fixture.password, recovery.access("work", session).recoveryPassword)

            val upgrade = RecoveryUpgrade(recovery, JvmPortableCmsVaultFormat(recovery), JvmPasswordDatabaseStorage(platform(root)))
            assertFailsWith<IllegalStateException> { upgrade.propose("work", session) }

            assertContentEquals(sealed, File(profile, "portable-recovery.pmk").readBytes())
            assertContentEquals(fixture.p12, File(profile, "work.recovery.p12").readBytes())
            assertFalse(File(profile, "portable-recovery.previous").exists())
        } finally {
            session.destroy()
        }
    }

    @Test
    fun refusesToRestoreWithoutAMatchingPinAndPreservesBothFiles() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val fixture = createLegacyFixture("work", session)
            val recovery = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService())
            val profile = File(root, "keystore/work")
            val previous = File(profile, "portable-recovery.previous")
            val live = File(profile, "work.recovery.p12")
            previous.writeBytes(fixture.p12)
            live.writeBytes(byteArrayOf(0))
            for (pin in listOf(null, Base64.getEncoder().encodeToString(ByteArray(32)))) {
                val record = RecoveryRecord("base64url-v1", fixture.password, legacyCertPin = pin)
                installRecord(profile, record.encodeV3(), session)
                assertFailsWith<IllegalStateException> { recovery.open("work", session) }
                assertContentEquals(byteArrayOf(0), live.readBytes())
                assertContentEquals(fixture.p12, previous.readBytes())
            }
        } finally {
            session.destroy()
        }
    }

    @Test
    fun delayedReaderUsesTheRecordAndLiveP12ThatWonTheLock() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val fixture = createLegacyFixture("work", session)
            val recovery = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService())
            val profile = File(root, "keystore/work")
            val previous = File(profile, "portable-recovery.previous")
            val live = File(profile, "work.recovery.p12")
            val phrase = Bip39RecoveryPhrase.fromEntropy(ByteArray(32))
            val replacement = fixture.p12WithPassword(phrase)
            val pin = MessageDigest.getInstance("SHA-256").digest(fixture.certificate.encoded)
            val encodedPin = Base64.getEncoder().encodeToString(pin)
            val current = RecoveryRecord("bip39-en-24-v1", phrase, legacyCertPin = encodedPin)
            previous.writeBytes(fixture.p12)
            live.writeBytes(byteArrayOf(0))

            val result = delayedRead(profile, { recovery.open("work", session).password }) {
                live.writeBytes(replacement)
                installRecord(profile, current.encodeV3(), session)
            }

            assertEquals(phrase, result.getOrThrow())
            assertContentEquals(replacement, live.readBytes())
            assertContentEquals(fixture.p12, previous.readBytes())
        } finally {
            session.destroy()
        }
    }

    @Test
    fun delayedReaderRechecksThePreviousFileBeforeRestoring() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val fixture = createLegacyFixture("work", session)
            val profile = File(root, "keystore/work")
            val previous = File(profile, "portable-recovery.previous")
            val live = File(profile, "work.recovery.p12")
            val recovery = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService())
            previous.writeBytes(fixture.p12)
            live.writeBytes(byteArrayOf(0))

            val result = delayedRead(profile, { recovery.open("work", session).password }) {
                previous.writeBytes(byteArrayOf(1))
            }

            assertTrue(result.isFailure)
            assertContentEquals(byteArrayOf(0), live.readBytes())
            assertContentEquals(byteArrayOf(1), previous.readBytes())
        } finally {
            session.destroy()
        }
    }

    @Test
    fun delayedRaiseLeavesANewerVersionThreeRecordIntact() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val profile = File(root, "keystore/work").apply { mkdirs() }
            val recovery = JvmPortableVaultRecovery(platform(root), JvmSecureRandomService())
            val old = assertNotNull(javaClass.getResourceAsStream("/recovery/record-v1.bin")).use { it.readBytes() }
            installRecord(profile, old, session)
            val phrase = Bip39RecoveryPhrase.fromEntropy(ByteArray(32))
            val current = RecoveryRecord("bip39-en-24-v1", phrase)
            lateinit var winner: ByteArray

            val result = delayedRead(profile, { recovery.raiseRecord("work", session).secret }) {
                winner = installRecord(profile, current.encodeV3(), session)
            }

            assertEquals(phrase, result.getOrThrow())
            assertContentEquals(winner, File(profile, "portable-recovery.pmk").readBytes())
        } finally {
            session.destroy()
        }
    }

    /**
     * A record sealed under another device's master key — exactly what a keystore sync from before
     * the recovery-file exclusions left behind. The failure must stay a failure (fail closed; no
     * self-heal), but it must name the cause and the files involved rather than surfacing as a bare
     * authentication error, because "the RECOVERY_PASSWORD key file failed authentication" points an
     * operator at nothing.
     */
    @Test
    fun open_namesTheRecoveryArtifactsWhenAForeignSealedRecordDoesNotOpen() {
        val peerSession = PasswordVaultCipher().createSession("peer-login").sessionKey
        val localSession = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            createLegacyFixture("synced", peerSession)

            val failure = assertFailsWith<IllegalStateException> {
                JvmPortableVaultRecovery(platform(root), JvmSecureRandomService()).access("synced", localSession)
            }

            val message = failure.message.orEmpty()
            assertTrue("portable-recovery.pmk" in message, "must name the sealed record, was: $message")
            assertTrue("synced.recovery.p12" in message, "must name the recovery P12, was: $message")
            assertTrue("synced.recovery.crt" in message, "must name the certificate, was: $message")
            val advice = "Keep the files, restore them from a backup, or open the vault file with the saved phrase."
            assertTrue(advice in message)
            assertFalse("remov" in message)
            assertFalse("delet" in message)
        } finally {
            peerSession.destroy()
            localSession.destroy()
        }
    }

    private fun delayedRead(
        profile: File,
        read: () -> String,
        change: () -> Unit,
    ): Result<String> {
        val result = AtomicReference<Result<String>>()
        val worker = ArtifactDirectoryLock.withLock(profile) {
            val reader = thread { result.set(runCatching { read() }) }
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            while (reader.stackTrace.none { it.className == ArtifactDirectoryLock::class.java.name }) {
                assertTrue(reader.isAlive && System.nanoTime() < deadline, "reader did not reach the artifact lock")
                Thread.sleep(5)
            }
            change()
            reader
        }
        worker.join(TimeUnit.SECONDS.toMillis(60))
        assertFalse(worker.isAlive)
        return result.get()
    }

    private fun installRecord(profile: File, bytes: ByteArray, session: VaultSessionKey): ByteArray {
        try {
            val sealed = KeyFileEnvelope.seal(bytes, KeyFilePurpose.RECOVERY_PASSWORD, session)
            File(profile, "portable-recovery.pmk").writeBytes(sealed)
            return sealed
        } finally {
            bytes.fill(0)
        }
    }

    private fun LegacyFixture.p12WithPassword(password: String): ByteArray =
        LowPbePkcs12Writer.encode("passmanRecovery", keyPair.private, listOf(certificate), password.toCharArray())

    private fun createLegacyFixture(username: String, session: VaultSessionKey): LegacyFixture {
        val password = "K5M75bFE9Vqapxvt_KiOv0_9k7tKEtQJ1-aNSkN0KpQ"
        val keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }.generateKeyPair()
        val certificate = Pkcs12Certificates.selfSignedRsa(keyPair, "Passman portable recovery $username")
        val profile = File(root, "keystore/$username").apply { mkdirs() }
        val p12 = LowPbePkcs12Writer.encode("passmanRecovery", keyPair.private, listOf(certificate), password.toCharArray())
        File(profile, "$username.recovery.p12").writeBytes(p12)
        val pin = MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
        val passwordBytes = password.encodeToByteArray()
        val record = byteArrayOf(1, passwordBytes.size.toByte()) + passwordBytes + pin
        val sealed = KeyFileEnvelope.seal(record, KeyFilePurpose.RECOVERY_PASSWORD, session)
        File(profile, "portable-recovery.pmk").writeBytes(sealed)
        return LegacyFixture(username, password, keyPair, certificate, p12)
    }

    private fun openP12(file: File, password: String): KeyStore {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
        return KeyStore.getInstance("PKCS12", BouncyCastleProvider.PROVIDER_NAME).apply {
            file.inputStream().use { load(it, password.toCharArray()) }
        }
    }

    private class LegacyFixture(
        val username: String,
        val password: String,
        val keyPair: KeyPair,
        val certificate: X509Certificate,
        val p12: ByteArray,
    )

    private fun platform(root: File) = object : Platform() {
        override fun getLocalPath(): String = root.absolutePath
    }
}
