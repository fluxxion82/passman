package ai.passman.platform.prefs

import java.util.prefs.AbstractPreferences

/**
 * On macOS the JDK rewrites one shared plist dictionary for shallow nodes under `userRoot()`.
 * An in-memory tree keeps the JDK's limits without touching the installed app's preferences.
 */
internal class InMemoryPreferences private constructor(
    parent: InMemoryPreferences?,
    name: String,
) : AbstractPreferences(parent, name) {
    constructor() : this(null, "")

    private val values = mutableMapOf<String, String>()

    // The inherited implementation consults the platform's user root, even from toString().
    override fun isUserNode(): Boolean = true

    override fun putSpi(key: String, value: String) { values[key] = value }
    override fun getSpi(key: String): String? = values[key]
    override fun removeSpi(key: String) { values.remove(key) }
    override fun keysSpi(): Array<String> = values.keys.toTypedArray()
    override fun removeNodeSpi() = values.clear()

    // AbstractPreferences tracks live children. There are no additional children on disk.
    override fun childSpi(name: String): AbstractPreferences =
        InMemoryPreferences(this, name).apply { newNode = true }
    override fun childrenNamesSpi(): Array<String> = emptyArray()
    override fun syncSpi() = Unit
    override fun flushSpi() = Unit
}
