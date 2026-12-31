package ai.passman.repo

import ai.passman.crypto.io.DurableFiles
import ai.passman.domain.base.model.Outcome
import ai.passman.logging.KLogger
import java.io.File
import java.io.IOException
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively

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

/**
 * As [withOutputFile], except that [block] writes into a hidden staging file in the output directory
 * and nothing is published until it has finished.
 *
 * After [block] succeeds, reserve a fresh name and check [isCurrent] immediately before and after
 * moving the staged file. A superseded run throws [CancellationException] and removes the reservation
 * or the briefly visible result. Cancellation after the last check leaves the output in place.
 * The staging file is removed on every path.
 *
 * [published] rewrites [block]'s result, which names the staging file, to name the published one.
 */
internal inline fun <T : Any> withStagedOutputFile(
    sourcePath: String,
    outputDirectory: File,
    appendName: String,
    isCurrent: () -> Boolean,
    published: (T, File) -> T,
    block: (File) -> Outcome<T>,
): Outcome<T> {
    val staging = newStagingFile(sourcePath, outputDirectory)
    try {
        val outcome = block(staging)
        if (outcome !is Outcome.Success) return outcome
        val target = newOutputFile(sourcePath, outputDirectory, appendName)
        var keepTarget = false
        try {
            if (!isCurrent()) throw CancellationException("The operation was superseded before its output was published.")
            DurableFiles.replace(staging, target)
            if (!isCurrent()) throw CancellationException("The operation was superseded while publishing its output.")
            val result = Outcome.Success(published(outcome.value, target))
            keepTarget = true
            return result
        } finally {
            if (!keepTarget) target.delete()
        }
    } finally {
        staging.delete()
    }
}

/** A hidden file in [outputDirectory] that no output name can take. Same filesystem, so the publish is a rename. */
internal fun newStagingFile(sourcePath: String, outputDirectory: File): File {
    if (!File(sourcePath).isFile) {
        throw IllegalArgumentException("File does not exist: $sourcePath")
    }
    if (!outputDirectory.isDirectory && !outputDirectory.mkdirs()) {
        throw IOException("could not create the output directory: $outputDirectory")
    }
    return File.createTempFile(".passman-output-", ".partial", outputDirectory.canonicalFile)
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
@OptIn(ExperimentalPathApi::class)
fun clearCryptOutputs(platform: Platform) {
    try {
        // Path deletion leaves the targets of symbolic links alone.
        File(platform.getLocalPath(), Platform.CRYPT_OUTPUT_DIR).toPath().deleteRecursively()
    } catch (_: Exception) {
        KLogger.w { "Could not clear all crypt outputs." }
    }
}
