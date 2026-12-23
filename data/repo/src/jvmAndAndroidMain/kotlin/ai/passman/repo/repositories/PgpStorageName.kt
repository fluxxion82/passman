package ai.passman.repo.repositories

// Leave space for the collision number, "_secret_ring.asc" and the writer's random temp suffix.
private const val MAX_BASE_BYTES = 200
private val deviceName = Regex("""CON|PRN|AUX|NUL|(?:COM|LPT)[1-9¹²³]""", RegexOption.IGNORE_CASE)

/** Only for new files. Existing ring names are discovered and used verbatim. */
internal fun pgpStorageBaseName(name: String): String {
    val input = name.trimStart('.', ' ')
    val base = buildString {
        // Windows also treats a device name followed by an extension as a device.
        if (deviceName.matches(input.substringBefore('.').trimEnd(' '))) append('_')
        var bytes = length
        var index = 0
        while (index < input.length) {
            val char = input[index]
            index += Character.charCount(input.codePointAt(index))
            // DurableFiles takes a 64-unit UTF-16 prefix for staging, which can split a surrogate pair.
            val safe = if (char in "/\\<>:\"|?*" || char.isISOControl() || char.isSurrogate()) '_' else char
            bytes += when {
                safe.code < 0x80 -> 1
                safe.code < 0x800 -> 2
                else -> 3
            }
            if (bytes > MAX_BASE_BYTES) break
            append(safe)
        }
    }
    return base.trimEnd('.', ' ').ifEmpty { "key" }
}
