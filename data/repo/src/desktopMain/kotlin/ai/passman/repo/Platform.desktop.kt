package ai.passman.repo

import java.io.File

class DesktopPlatform(private val profile: DesktopProfile) : Platform() {
    override fun getLocalPath(): String {
        val home = (System.getenv("APPDATA") ?: System.getProperty("user.home")) +
            File.separator + profile.dataDirName
        val homeFile = File(home)
        if (!homeFile.exists()) {
            homeFile.mkdirs()
        }

        return home
    }

    override fun cryptOutputPath(sourcePath: String): String =
        File(sourcePath).absoluteFile.parent
            ?: throw IllegalArgumentException("No parent directory found for the file: $sourcePath")
}
