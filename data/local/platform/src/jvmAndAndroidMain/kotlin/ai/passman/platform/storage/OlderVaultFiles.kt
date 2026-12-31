package ai.passman.platform.storage

import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.security.MessageDigest
import org.bouncycastle.util.encoders.Hex

/** Used only while holding the vault directory's file lock. */
internal class OlderVaultFiles(private val live: File) {
    private val directory = checkNotNull(live.parentFile)

    fun readLive(): ByteArray = readRegularFile(live)

    fun names(): List<String> = checkNotNull(directory.list()).filter { name ->
        name.startsWith(live.name + ".premigration.") || name.startsWith(live.name + ".unreadable.")
    }.sorted()

    fun matchesName(name: String, bytes: ByteArray): Boolean {
        if (name == live.name + PRE_MIGRATION_SUFFIX) return true
        val hash = Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(bytes))
        val suffix = name.removePrefix(live.name)
        if (suffix == name) return false
        val base = when {
            suffix.startsWith(".premigration.cms-rsa.") -> ".premigration.cms-rsa.$hash"
            suffix.startsWith(".unreadable.") -> ".unreadable.$hash"
            else -> return false
        }
        return suffix == base || (suffix.startsWith(base) && NUMBERED_COPY.matches(suffix.removePrefix(base)))
    }

    fun modifiedAtMs(name: String): Long =
        Files.getLastModifiedTime(File(directory, name).toPath(), NOFOLLOW_LINKS).toMillis()

    fun readCopy(name: String): ByteArray {
        val file = File(directory, name)
        check(file.parentFile == directory && file.name == name)
        val path = file.toPath()
        check(Files.isRegularFile(path, NOFOLLOW_LINKS))
        check(!Files.isSameFile(path, live.toPath()))
        val backup = File(live.path + ".bak").toPath()
        check(Files.notExists(backup, NOFOLLOW_LINKS) || !Files.isSameFile(path, backup))
        return readRegularFile(file)
    }

    fun deleteIfUnchanged(name: String, expected: ByteArray, checkSession: () -> Unit): Boolean {
        check(matchesName(name, expected))
        if (!readCopy(name).contentEquals(expected)) return false
        checkSession()
        Files.delete(File(directory, name).toPath())
        return true
    }

    private fun readRegularFile(file: File): ByteArray {
        check(Files.isDirectory(directory.toPath(), NOFOLLOW_LINKS))
        val path = file.toPath()
        check(Files.isRegularFile(path, NOFOLLOW_LINKS))
        return Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readBytes() }
    }

    private companion object {
        val NUMBERED_COPY = Regex("-(?:[2-9]|[1-9][0-9]+)")
    }
}
