package ai.passman.repo

abstract class Platform {
    abstract fun getLocalPath(): String

    // A sibling of pgp/ and keystore/, never a child: DirectoryBundler ships those two whole.
    open fun cryptOutputPath(sourcePath: String): String = "${getLocalPath()}/$CRYPT_OUTPUT_DIR"

    companion object {
        const val CRYPT_OUTPUT_DIR = "crypt"
    }
}
