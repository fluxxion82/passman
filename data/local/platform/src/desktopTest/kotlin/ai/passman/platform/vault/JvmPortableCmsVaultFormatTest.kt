package ai.passman.platform.vault

import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.platform.recovery.JvmPortableVaultRecovery
import ai.passman.repo.Platform
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class JvmPortableCmsVaultFormatTest {
    private val root = Files.createTempDirectory("portable-cms-test").toFile()

    @AfterTest
    fun tearDown() {
        root.deleteRecursively()
    }

    @Test
    fun sealsAndOpensAuthenticatedJson() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val format = JvmPortableCmsVaultFormat(JvmPortableVaultRecovery(platform(root), JvmSecureRandomService()))
            val plaintext = "[{\"entryName\":\"example\"}]".encodeToByteArray()

            val ciphertext = format.seal("work", plaintext, session)

            assertEquals(VaultKind.Current, format.kind(ciphertext))
            assertContentEquals(plaintext, format.open("work", ciphertext, session))
            ciphertext[ciphertext.lastIndex] = (ciphertext.last() + 1).toByte()
            assertFails { format.open("work", ciphertext, session) }
        } finally {
            session.destroy()
        }
    }

    @Test
    fun neitherOpeningNorSealingOverAnOrphanedPortableVaultCreatesMaterial() {
        val session = PasswordVaultCipher().createSession("login-password").sessionKey
        try {
            val format = JvmPortableCmsVaultFormat(JvmPortableVaultRecovery(platform(root), JvmSecureRandomService()))
            val rsa = LegacyVaultWriter(root, "source").seal(ByteArray(0))
            val current = format.seal("source", ByteArray(0), session)
            assertEquals(VaultKind.NotPortable, format.kind(byteArrayOf(1, 2, 3)))
            assertEquals(VaultKind.LegacyRsa, format.kind(rsa))
            val vault = File(root, "database/${"work".hashCode()}_encrypted_passman.database")
            vault.parentFile!!.mkdirs()
            for (bytes in listOf(rsa, current)) {
                vault.writeBytes(bytes)
                assertFailsWith<IllegalStateException> { format.open("work", bytes, session) }
                assertFailsWith<IllegalStateException> { format.seal("work", ByteArray(0), session) }
                assertContentEquals(bytes, vault.readBytes())
                assertFalse(File(root, "keystore/work").exists())
            }
            vault.writeBytes(ByteArray(0))
            val profile = File(root, "keystore/work").apply { mkdirs() }
            for (name in listOf("work.recovery.crt", "work.recovery.p12")) {
                val orphan = File(profile, name).apply { writeBytes(byteArrayOf(7)) }
                assertFailsWith<IllegalStateException> { format.seal("work", ByteArray(0), session) }
                assertFalse(File(profile, "portable-recovery.pmk").exists())
                assertContentEquals(byteArrayOf(7), orphan.readBytes())
                assertTrue(orphan.delete())
            }
            assertEquals(VaultKind.Current, format.kind(format.seal("work", ByteArray(0), session)))
        } finally {
            session.destroy()
        }
    }

    private fun platform(root: File) = object : Platform() {
        override fun getLocalPath(): String = root.absolutePath
    }
}
