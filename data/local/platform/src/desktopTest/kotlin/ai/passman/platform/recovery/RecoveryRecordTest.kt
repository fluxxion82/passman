package ai.passman.platform.recovery

import ai.passman.crypto.keyring.KeyFileEnvelope
import ai.passman.crypto.keyring.KeyFilePurpose
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.repo.Platform
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.Base64
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlinx.serialization.json.Json

class RecoveryRecordTest {
    private val root = Files.createTempDirectory("recovery-record-test").toFile()
    private val recovery = JvmPortableVaultRecovery(
        object : Platform() {
            override fun getLocalPath(): String = root.absolutePath
        },
        JvmSecureRandomService(),
    )
    private val session = PasswordVaultCipher().createSession("login-password").sessionKey
    private val password = "K5M75bFE9Vqapxvt_KiOv0_9k7tKEtQJ1-aNSkN0KpQ"
    private val phrase = List(23) { "abandon" }.plus("art").joinToString(" ")
    private val pin = Base64.getEncoder().encodeToString(ByteArray(32) { it.toByte() })

    @AfterTest
    fun tearDown() {
        session.destroy()
        root.deleteRecursively()
    }

    @Test
    fun readingBothOldLayoutsLeavesTheSealedBytesUntouched() {
        for (version in 1..2) {
            val user = "old-$version"
            val file = installFixture(user, version)
            val before = file.readBytes()

            val record = recovery.readRecord(user, session)

            assertEquals(version.toByte(), record.version)
            assertEquals(if (version == 1) "base64url-v1" else "bip39-en-24-v1", record.format)
            assertEquals(if (version == 1) password else phrase, record.secret)
            assertNull(record.legacySecret)
            assertEquals(pin, record.legacyCertPin)
            assertContentEquals(before, file.readBytes())
        }
    }

    @Test
    fun versionThreeStoresOnlyTheSpecifiedJsonFieldsInsideTheRecoveryEnvelope() {
        val record = RecoveryRecord("bip39-en-24-v1", phrase, password, pin)
        recovery.publishNewRecord("work", record, session)

        val opened = recovery.readRecord("work", session)
        assertEquals(3.toByte(), opened.version)
        assertEquals("bip39-en-24-v1", opened.format)
        assertEquals(phrase, opened.secret)
        assertEquals(password, opened.legacySecret)
        assertEquals(pin, opened.legacyCertPin)
        assertFalse(phrase in opened.toString())
        assertFalse(password in opened.toString())
        assertJson(
            file("work"),
            """{"format":"bip39-en-24-v1","secret":"$phrase","legacySecret":"$password","legacyCertPin":"$pin"}""",
        )
    }

    @Test
    fun firstPublisherWinsAndNeedsNoP12OrCertificate() {
        val first = RecoveryRecord("bip39-en-24-v1", phrase)
        recovery.publishNewRecord("work", first, session)
        val before = file("work").readBytes()

        val winner = recovery.publishNewRecord("work", RecoveryRecord("base64url-v1", password), session)

        assertEquals(phrase, winner.secret)
        assertNull(winner.legacySecret)
        assertNull(winner.legacyCertPin)
        assertContentEquals(before, file("work").readBytes())
        assertJson(file("work"), """{"format":"bip39-en-24-v1","secret":"$phrase"}""")
        assertEquals(listOf("portable-recovery.pmk"), file("work").parentFile!!.listFiles()!!.map { it.name })
    }

    @Test
    fun deniedLinkRenamesOnlyACompleteRecordAndNeverReplacesAnExistingOne() {
        val first = RecoveryRecord("bip39-en-24-v1", phrase)
        val winner = recovery.publishNewRecord("work", first, session) { target, temporary ->
            assertFalse(target.exists())
            assertEquals(target.parentFile, temporary.parentFile)
            assertJson(temporary, """{"format":"bip39-en-24-v1","secret":"$phrase"}""")
            throw IOException("hard links denied")
        }
        assertEquals(phrase, winner.secret)
        val before = file("work").readBytes()
        val other = RecoveryRecord("base64url-v1", password)
        val existing = recovery.publishNewRecord("work", other, session) { _, _ ->
            throw UnsupportedOperationException("no hard links")
        }
        assertEquals(phrase, existing.secret)
        assertContentEquals(before, file("work").readBytes())
        assertEquals(listOf("portable-recovery.pmk"), file("work").parentFile!!.listFiles()!!.map { it.name })

        val denied = recovery.publishNewRecord("other", other, session) { _, _ ->
            throw SecurityException("hard links denied")
        }
        assertEquals(password, denied.secret)
        assertJson(file("other"), """{"format":"base64url-v1","secret":"$password"}""")
    }

    @Test
    fun raisesEitherOldRecordOncePreservingTheSecretFormatAndPin() {
        for (version in 1..2) {
            val user = "old-$version"
            val file = installFixture(user, version)
            val format = if (version == 1) "base64url-v1" else "bip39-en-24-v1"
            val secret = if (version == 1) password else phrase

            val raised = recovery.raiseRecord(user, session)

            assertEquals(3.toByte(), raised.version)
            assertJson(file, """{"format":"$format","secret":"$secret","legacyCertPin":"$pin"}""")
            val before = file.readBytes()
            assertEquals(secret, recovery.raiseRecord(user, session).secret)
            assertContentEquals(before, file.readBytes())
        }
    }

    @Test
    fun rejectsUnknownFormatsInvalidPinsAndIncompleteRecordsWithoutExposingTheSecret() {
        val invalid = listOf(
            """{"format":"unknown","secret":"$password"}""",
            """{"format":"base64url-v1","secret":"$password","legacyCertPin":"AQI="}""",
            """{"format":"base64url-v1","secret":"$password","legacyCertPin":"!"}""",
            """{"format":"bip39-en-24-v1"}""",
            """{"format":"base64url-v1","secret":"$password",""",
        )
        for (json in invalid) {
            val file = install("work", byteArrayOf(3) + json.encodeToByteArray())
            val before = file.readBytes()
            val failure = assertFailsWith<IllegalArgumentException> { recovery.readRecord("work", session) }
            assertFalse(password in failure.message.orEmpty())
            assertContentEquals(before, file.readBytes())
        }
    }

    // Frozen plaintext records use the 1.0.7 layout. Only the device-specific envelope is made here.
    private fun installFixture(user: String, version: Int): File =
        assertNotNull(javaClass.getResourceAsStream("/recovery/record-v$version.bin"))
            .use { install(user, it.readBytes()) }

    private fun install(user: String, bytes: ByteArray): File {
        val file = file(user)
        file.parentFile!!.mkdirs()
        try {
            file.writeBytes(KeyFileEnvelope.seal(bytes, KeyFilePurpose.RECOVERY_PASSWORD, session))
            return file
        } finally {
            bytes.fill(0)
        }
    }

    private fun assertJson(file: File, expected: String) {
        val bytes = KeyFileEnvelope.open(file.readBytes(), KeyFilePurpose.RECOVERY_PASSWORD, session)
        try {
            assertEquals(3.toByte(), bytes[0])
            assertEquals(Json.parseToJsonElement(expected), Json.parseToJsonElement(bytes.decodeToString(1)))
        } finally {
            bytes.fill(0)
        }
    }

    private fun file(user: String) = File(root, "keystore/$user/portable-recovery.pmk")
}
