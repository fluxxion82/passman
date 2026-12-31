package ai.passman.repo

import ai.passman.crypto.io.DurableWriter
import ai.passman.logging.KLogger
import ai.passman.repo.io.SecureFiles
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.Paths
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.openpgp.PGPUtil

class SecretKeyExports(private val platform: Platform) {
    private fun root(): Path {
        val crypt = Paths.get(platform.getLocalPath()).toRealPath().resolve(Platform.CRYPT_OUTPUT_DIR)
        val root = crypt.resolve("secret-keys")
        check(!Files.isSymbolicLink(crypt) && !Files.isSymbolicLink(root))
        return root
    }

    internal fun write(name: String, packets: ByteArray, durable: DurableWriter): File {
        val root = root()
        SecureFiles.ownerOnlyDirs(root.toFile())
        check(root.toRealPath() == root)
        val directory = Files.createTempDirectory(root, "export-")
        val target = directory.resolve(name)
        try {
            check(directory.toRealPath() == directory && target.parent == directory)
            SecureFiles.ownerOnlyDir(directory.toFile())
            val armor = ByteArrayOutputStream()
            ArmoredOutputStream(armor).use { it.write(packets) }
            val expected = armor.toByteArray()
            durable.write(target.toFile(), SecureFiles::ownerOnly) { it.write(expected) }

            check(target.toRealPath() == target && Files.isRegularFile(target, NOFOLLOW_LINKS))
            val written = Files.newInputStream(target, NOFOLLOW_LINKS).use { it.readBytes() }
            check(written.contentEquals(expected))
            check(PGPUtil.getDecoderStream(written.inputStream()).use { it.readBytes() }.contentEquals(packets))
            return target.toFile()
        } catch (error: Throwable) {
            discard(target.toString())
            throw error
        }
    }

    // A delayed dismissal must never remove a newer export or the live key.
    fun discard(path: String) {
        try {
            val file = Paths.get(path)
            val directory = file.parent ?: return
            if (directory.parent != root() || !directory.fileName.toString().startsWith("export-")) return
            if (!Files.isDirectory(directory, NOFOLLOW_LINKS)) return
            check(directory.toRealPath() == directory)
            Files.deleteIfExists(file)
            Files.deleteIfExists(directory)
        } catch (_: Exception) {
            KLogger.w { "Could not delete the temporary private key export." }
        }
    }

    @OptIn(ExperimentalPathApi::class)
    fun clear() {
        try {
            val root = root()
            if (!Files.isDirectory(root, NOFOLLOW_LINKS)) return
            check(root.toRealPath() == root)
            root.deleteRecursively()
        } catch (_: Exception) {
            KLogger.w { "Could not clear temporary private key exports." }
        }
    }
}
