package ai.passman.platform.prefs

import com.russhwolf.settings.Settings

interface EncryptionSettingsFactory {
    fun createEncrypted(name: String): Settings
}

/** A store that may hold writes in memory: `java.util.prefs` on Linux does, for up to 30 seconds. */
interface FlushableSettings : Settings {
    /** Persists pending writes to disk before returning. Throws if persistence fails. */
    fun flush()
}
