package ai.passman.platform.prefs

import java.util.prefs.AbstractPreferences
import java.util.prefs.BackingStoreException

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

/** Each open starts from the last flushed values, as after a crash. */
internal class WriteBackPreferencesStore {
    private data class Flush(val writeToDisk: Boolean, val fail: Boolean)

    private val disk = mutableMapOf<String, Map<String, String>>()
    private val flushes = ArrayDeque<Flush>()
    var flushAttempts = 0
        private set

    fun enqueueFlush(writeToDisk: Boolean, fail: Boolean) {
        flushes.addLast(Flush(writeToDisk, fail))
    }

    fun open(): AbstractPreferences = Node(null, "")

    private inner class Node(parent: Node?, name: String) : AbstractPreferences(parent, name) {
        private val path = absolutePath()
        private val values = disk[path].orEmpty().toMutableMap()

        override fun isUserNode() = true
        override fun putSpi(key: String, value: String) { values[key] = value }
        override fun getSpi(key: String): String? = values[key]
        override fun removeSpi(key: String) { values.remove(key) }
        override fun keysSpi(): Array<String> = values.keys.toTypedArray()
        override fun removeNodeSpi() { disk.remove(path) }
        override fun childSpi(name: String): AbstractPreferences = Node(this, name)
        override fun childrenNamesSpi(): Array<String> = disk.keys
            .filter { it != "/" && it.substringBeforeLast('/').ifEmpty { "/" } == path }
            .map { it.substringAfterLast('/') }
            .toTypedArray()
        override fun syncSpi() = Unit

        override fun flushSpi() {
            flushAttempts++
            val flush = flushes.removeFirstOrNull() ?: Flush(writeToDisk = true, fail = false)
            if (flush.writeToDisk) disk[path] = values.toMap()
            if (flush.fail) throw BackingStoreException("simulated preferences flush failure")
        }
    }
}
