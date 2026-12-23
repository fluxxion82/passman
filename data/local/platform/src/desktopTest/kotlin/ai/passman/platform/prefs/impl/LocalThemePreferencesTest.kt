package ai.passman.platform.prefs.impl

import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.settings.model.ThemeMode
import ai.passman.platform.prefs.DesktopEncryptionSettingsFactory
import ai.passman.platform.prefs.EncryptionSettingsFactory
import ai.passman.platform.prefs.InMemoryPreferences
import ai.passman.repo.DesktopProfile
import com.microsoft.credentialstorage.SecretStore
import com.microsoft.credentialstorage.model.StoredCredential
import com.russhwolf.settings.MapSettings
import java.nio.file.Files
import kotlin.coroutines.CoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking

class LocalThemePreferencesTest {

    @Test
    fun `missing mode defaults to system`() = runBlocking {
        assertEquals(ThemeMode.System, preferences().getMode())
    }

    @Test
    fun `each theme mode round trips`() = runBlocking {
        val preferences = preferences()

        listOf(ThemeMode.System, ThemeMode.Light, ThemeMode.Dark).forEach { mode ->
            preferences.setMode(mode)

            assertEquals(mode, preferences.getMode())
        }
    }

    @Test
    fun `unrecognised stored mode defaults to system`() = runBlocking {
        val settings = MapSettings().apply { putString("theme_mode", "sepia") }

        assertEquals(ThemeMode.System, preferences(settings).getMode())
    }

    @Test
    fun `theme preference is readable without a user session`() = runBlocking {
        // Reopen the encrypted theme before login with only the test profile and its in-memory key.
        val root = InMemoryPreferences()
        val credentials = FakeCredentialStore()
        val directory = Files.createTempDirectory("passman-theme-").toFile()
        try {
            fun openPreferences() = LocalThemePreferences(
                encryptedFactory = DesktopEncryptionSettingsFactory(
                    profile = DesktopProfile.Debug,
                    credentialStorage = { credentials },
                    rootNode = { root },
                    profileDirectory = { directory },
                ),
                coroutinesContextFacade = UnconfinedFacade,
            )

            val preferences = openPreferences()
            assertEquals(ThemeMode.System, preferences.getMode())
            preferences.setMode(ThemeMode.Dark)

            assertEquals(ThemeMode.Dark, openPreferences().getMode())
            assertEquals(setOf(DesktopProfile.Debug.masterKeyName), credentials.names)
            assertTrue(root.nodeExists("theme_prefs"))
            assertTrue(root.node("theme_prefs").keys().isNotEmpty())
            assertTrue(directory.resolve("prefs.lock").isFile)
        } finally {
            directory.deleteRecursively()
        }
    }

    private class FakeCredentialStore : SecretStore<StoredCredential> {
        private val entries = mutableMapOf<String, StoredCredential>()
        val names: Set<String> get() = entries.keys

        // A caller can clear a credential's password after handing it to the store or reading it.
        private fun StoredCredential.copy() = StoredCredential(username, password.copyOf())

        override fun get(key: String): StoredCredential? = entries[key]?.copy()

        override fun add(key: String, credential: StoredCredential): Boolean {
            entries[key] = credential.copy()
            return true
        }

        override fun delete(key: String): Boolean = entries.remove(key) != null

        override fun isSecure(): Boolean = true
    }

    private fun preferences(settings: MapSettings = MapSettings()) = LocalThemePreferences(
        encryptedFactory = object : EncryptionSettingsFactory {
            override fun createEncrypted(name: String) = settings
        },
        coroutinesContextFacade = UnconfinedFacade,
    )

    private object UnconfinedFacade : CoroutinesContextFacade {
        override val io: CoroutineContext = Dispatchers.Unconfined
        override val main: CoroutineContext = Dispatchers.Unconfined
        override val default: CoroutineContext = Dispatchers.Unconfined
        override val unconfined: CoroutineContext = Dispatchers.Unconfined
        override val errorHandler: CoroutineContext = Dispatchers.Unconfined
    }
}
