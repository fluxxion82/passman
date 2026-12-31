package ai.passman.platform.repository

import ai.passman.crypto.JvmCryptoService
import ai.passman.crypto.jca.BouncyCastleRegistry
import ai.passman.crypto.vault.PasswordVaultCipher
import ai.passman.crypto.vault.VaultSession
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.settings.model.PortableVaultStatus
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.platform.crypto.JvmSha256Service
import ai.passman.platform.recovery.JvmPortableVaultRecovery
import ai.passman.platform.recovery.RecoveryUpgrade
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.transfer.PasswordTransferService
import ai.passman.platform.vault.JvmPortableCmsVaultFormat
import ai.passman.platform.vault.VaultKind
import ai.passman.platform.vault.openLegacyVault
import ai.passman.repo.Platform
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.HexFormat
import kotlin.coroutines.CoroutineContext
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.core.qualifier.named
import org.koin.dsl.module
import org.koin.mp.KoinPlatform

/**
 * Opens profiles that this build did not write. The files under `frozen-1.0.7` were produced by the
 * code of the v1.0.7 tag: its recovery material, its vault format and its repository. No released
 * version creates a version-one record any more, so for `record-1` the P12 was encoded again with a
 * Base64URL password and the record written by that tag's own private function. Every value in them
 * is made up. Do not regenerate them with newer code; that would only test this build against itself.
 */
class FrozenProfileConversionTest {
    private val user = "alice"
    private val sessionId = "frozen-profile-conversion"
    private val livePath = "database/${user.hashCode()}_encrypted_passman.database"
    private val backupPath = "$livePath.bak"
    private val recordPath = "keystore/$user/portable-recovery.pmk"
    private val p12Path = "keystore/$user/$user.recovery.p12"
    private val crtPath = "keystore/$user/$user.recovery.crt"

    @Test
    fun convertsReleasedProfilesOnceAndKeepsOfflineRecovery() = runBlocking<Unit> {
        startKoin {
            modules(module {
                scope(named("sessionScope")) {
                    scoped(named(VAULT_SESSION_HANDLE)) { VaultSession() }
                }
            })
        }
        try {
            val scope = KoinPlatform.getKoin().getOrCreateScope("session-$sessionId", named("sessionScope"))
            val session = scope.get<VaultSession>(named(VAULT_SESSION_HANDLE))
            try {
                for (version in 1..2) {
                    val root = createTempDirectory("frozen-record-$version-").toFile()
                    try {
                        copyProfile(version, root)
                        val key = VaultSessionKey::class.java.getDeclaredConstructor(ByteArray::class.java)
                            .newInstance(root.resolve("session-key.bin").readBytes())
                        session.bind(key)
                        checkConversion(root, version, key)
                    } finally {
                        session.destroy()
                        root.deleteRecursively()
                    }
                }
            } finally {
                scope.close()
            }
        } finally {
            stopKoin()
        }
    }

    private suspend fun checkConversion(root: File, version: Int, key: VaultSessionKey) {
        val platform = object : Platform() {
            override fun getLocalPath() = root.absolutePath
        }
        val storage = JvmPasswordDatabaseStorage(platform)
        val recovery = JvmPortableVaultRecovery(platform, JvmSecureRandomService())
        val format = JvmPortableCmsVaultFormat(recovery)
        val repo = LocalPasswordRepository(
            userPreferences = Preferences(),
            coroutinesContextFacade = TestContexts,
            vaultCipher = PasswordVaultCipher(JvmCryptoService()),
            storage = storage,
            transferService = NoTransfer,
            entryIdentity = PasswordEntryIdentity(JvmSha256Service()),
            portableVaultFormat = format,
        )
        val secret = root.resolve("secret.txt").readText()
        val expected = Json.decodeFromString<List<PasswordEntry>>(root.resolve("entries.json").readText()).live()
        val original = storage.read(user)
        fun bytes(path: String) = root.resolve(path).takeIf { it.isFile }?.readBytes()
        val p12 = assertNotNull(bytes(p12Path))
        val digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(original))
        val retainedPath = "$livePath.premigration.cms-rsa.$digest"
        val preserved = mapOf(
            p12Path to p12,
            crtPath to assertNotNull(bytes(crtPath)),
            backupPath to bytes(backupPath),
            retainedPath to original,
        )
        fun assertPreserved() {
            for ((path, before) in preserved) assertContentEquals(before, bytes(path), path)
        }

        assertEquals(VaultKind.LegacyRsa, format.kind(original))
        assertEquals(version.toByte(), recovery.readRecord(user, key).version)
        assertEquals(expected, repo.getPasswordEntries(), "record-$version entries")
        val current = storage.read(user)
        assertEquals(VaultKind.Current, format.kind(current))
        val record = recovery.readRecord(user, key)
        assertEquals(3.toByte(), record.version)
        assertEquals(secret, record.secret)
        assertPreserved()
        val access = recovery.access(user, key)
        assertEquals(secret, access.recoveryPassword)
        assertEquals(PortableVaultStatus.Ready, access.status)

        val raised = bytes(recordPath)
        val database = root.resolve("database")
        val databaseFiles = database.list()?.sorted()
        assertEquals(expected, repo.getPasswordEntries())
        assertContentEquals(current, storage.read(user))
        assertContentEquals(raised, bytes(recordPath))
        assertEquals(databaseFiles, database.list()?.sorted())
        assertPreserved()

        val convertedPlaintext = format.open(user, current, key)
        val upgrade = RecoveryUpgrade(recovery, format, storage)
        val proposal = upgrade.propose(user, key)
        assertEquals(version == 1, proposal.isNew)
        upgrade.commit(user, key, proposal)
        val upgraded = recovery.access(user, key)
        assertEquals(proposal.phrase, upgraded.recoveryPassword)
        assertEquals(PortableVaultStatus.Ready, upgraded.status)
        val savedPassword = upgraded.previousRecoveryPassword ?: upgraded.recoveryPassword
        assertEquals(secret, savedPassword)
        assertContentEquals(convertedPlaintext, openOffline(original, p12, savedPassword))
    }

    private fun openOffline(vault: ByteArray, p12: ByteArray, password: String): ByteArray {
        val store = KeyStore.getInstance("PKCS12", BouncyCastleRegistry.provider)
        val chars = password.toCharArray()
        try {
            p12.inputStream().use { store.load(it, chars) }
            val material = JvmPortableVaultRecovery.RecoveryKeyMaterial(
                password,
                store.getKey("passmanRecovery", chars) as PrivateKey,
                store.getCertificate("passmanRecovery") as X509Certificate,
            )
            return openLegacyVault(vault, material)
        } finally {
            chars.fill(0.toChar())
        }
    }

    private fun copyProfile(version: Int, root: File) {
        for (path in listOf(livePath, backupPath, recordPath, p12Path, crtPath, "session-key.bin", "secret.txt", "entries.json")) {
            // The repository ignores *.p12, so the fixture has another name.
            val name = if (path == p12Path) "$path.bin" else path
            val resource = "/frozen-1.0.7/record-$version/$name"
            val input = javaClass.getResourceAsStream(resource)
            if (path == backupPath && input == null) continue
            assertNotNull(input, "Missing frozen fixture $resource").use { source ->
                val destination = root.resolve(path)
                destination.parentFile.mkdirs()
                destination.outputStream().use { source.copyTo(it) }
            }
        }
    }

    private inner class Preferences : UserPreferences {
        override suspend fun getUser(): AppUser = AppUser.LoggedIn(user, Password("fake-hash", "fake-salt"))
        override suspend fun upsert(user: AppUser) = Unit
        override suspend fun getStoredCredentials(username: String): Password? = null
        override suspend fun getUserState(): UserState? = null
        override suspend fun setUserState(state: UserState) = Unit
        override suspend fun getSessionId() = sessionId
        override suspend fun clear() = Unit
    }

    private object TestContexts : CoroutinesContextFacade {
        override val io: CoroutineContext = Dispatchers.Unconfined
        override val main = io
        override val default = io
        override val unconfined = io
        override val errorHandler = io
    }

    private object NoTransfer : PasswordTransferService {
        override suspend fun transferDatabaseBytes(
            decryptedDatabaseBytes: ByteArray, fileName: String, hostName: String, port: Int,
        ): Outcome<Unit> = error("Unexpected transfer")

        override suspend fun transferDatabaseBytes(
            decryptedDatabaseBytes: ByteArray, fileName: String, device: TrustedDevice, port: Int,
        ): Outcome<Unit> = error("Unexpected transfer")

        override suspend fun pullDatabase(device: TrustedDevice, port: Int): Outcome<ByteArray> =
            error("Unexpected transfer")
    }
}
