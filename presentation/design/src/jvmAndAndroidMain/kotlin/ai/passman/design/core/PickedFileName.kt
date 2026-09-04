package ai.passman.design.core

const val PICKED_FILES_DIR = "picked"

// Leaves room for a crypt suffix. The filesystem limit is ~255 BYTES, not characters.
private const val MAX_PICKED_NAME_BYTES = 200

// DISPLAY_NAME was a path segment straight off the cursor: "../files/keyring.pmk" landed in
// filesDir. Sanitised, not randomised - the importers name the installed artifact after it.
internal fun safePickedName(displayName: String?): String =
    displayName.orEmpty()
        .substringAfterLast('/')
        .substringAfterLast('\\')
        .filter { it.isLetterOrDigit() || it in "._- " }
        .trimStart('.')
        .takeBytes(MAX_PICKED_NAME_BYTES)
        .trim()
        .ifBlank { "picked" }

private fun String.takeBytes(max: Int): String {
    var bytes = 0
    var end = 0
    while (end < length) {
        // The filter above drops surrogates, so a character costs at most three bytes.
        val code = this[end].code
        val cost = if (code < 0x80) 1 else if (code < 0x800) 2 else 3
        if (bytes + cost > max) break
        bytes += cost
        end++
    }
    return substring(0, end)
}
