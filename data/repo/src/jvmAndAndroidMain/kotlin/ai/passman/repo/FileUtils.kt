package ai.passman.repo

import ai.passman.domain.base.model.Outcome
import java.io.File
import java.io.IOException

private const val MAX_OUTPUT_ATTEMPTS = 999

// The output exists before [block] runs, so a failure must delete it: an empty x_decrypted.ext
// reads as a result, and every retry would burn another name on the way to -999.
internal inline fun <T : Any> withOutputFile(
    sourcePath: String,
    outputDirectory: File,
    appendName: String,
    block: (File) -> Outcome<T>,
): Outcome<T> {
    val target = newOutputFile(sourcePath, outputDirectory, appendName)
    val outcome = try {
        block(target)
    } catch (t: Throwable) {
        target.delete()
        throw t
    }
    if (outcome is Outcome.Error) target.delete()
    return outcome
}

internal fun newOutputFile(sourcePath: String, outputDirectory: File, appendName: String): File {
    val source = File(sourcePath)
    if (!source.isFile) {
        throw IllegalArgumentException("File does not exist: $sourcePath")
    }
    if (!outputDirectory.isDirectory && !outputDirectory.mkdirs()) {
        throw IOException("could not create the output directory: $outputDirectory")
    }
    // Created through the resolved path, so a symlink swapped in for the output directory after the
    // check cannot redirect it. Swapping a real component for a symlink still can - backlog.
    val directory = outputDirectory.canonicalFile

    val leaf = source.name
    val base = leaf.substringBeforeLast('.', leaf).ifBlank { "output" }
    val extension = leaf.substringAfterLast('.', "").let { if (it.isEmpty()) "" else ".$it" }

    var attempt = 0
    while (true) {
        val suffix = if (attempt == 0) "" else "-$attempt"
        val target = File(directory, "$base" + "_$appendName$suffix$extension")
        if (target.canonicalFile.parentFile != directory) {
            throw IllegalArgumentException("output name escapes the output directory: $leaf")
        }
        if (target.createNewFile()) return target
        if (++attempt > MAX_OUTPUT_ATTEMPTS) {
            throw IOException("no free output name for $leaf in $outputDirectory")
        }
    }
}

// Half of these are decrypted plaintext, in storage nothing evicts: they end with the session.
fun clearCryptOutputs(platform: Platform) {
    File(platform.getLocalPath(), Platform.CRYPT_OUTPUT_DIR).deleteRecursively()
}
