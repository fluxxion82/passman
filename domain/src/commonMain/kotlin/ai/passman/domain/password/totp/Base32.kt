package ai.passman.domain.password.totp

/**
 * RFC 4648 base32 decoding, the alphabet authenticator seeds use. Pure Kotlin because `domain`
 * compiles for JS and iOS where no platform codec exists.
 */
object Base32 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    /** Reads stored seeds, including legacy padding and nonzero trailing bits. */
    fun decode(encoded: String): ByteArray {
        // Setup pages show secrets lowercase, spaced or dashed in groups; padding is often dropped.
        val cleaned = encoded.uppercase().filterNot { it == ' ' || it == '-' || it == '=' }
        val bytes = ArrayList<Byte>(cleaned.length * 5 / 8)
        var buffer = 0
        var bitsHeld = 0
        for (char in cleaned) {
            val value = ALPHABET.indexOf(char)
            require(value >= 0) { "'$char' is not a base32 character" }
            buffer = (buffer shl 5) or value
            bitsHeld += 5
            if (bitsHeld >= 8) {
                bitsHeld -= 8
                bytes.add(((buffer shr bitsHeld) and 0xFF).toByte())
            }
        }
        return bytes.toByteArray()
    }

    /** Validates new seeds as ASCII base32 with optional grouping and RFC 4648 padding. */
    internal fun decodeStrict(encoded: String): ByteArray {
        var length = 0
        var padding = 0
        var lastValue = 0
        for (char in encoded) {
            when (char) {
                ' ', '-' -> continue
                '=' -> padding++
                in 'A'..'Z', in 'a'..'z', in '2'..'7' -> {
                    require(padding == 0) { "base32 data after padding" }
                    length++
                    lastValue = ALPHABET.indexOf(char.uppercaseChar())
                }
                else -> throw IllegalArgumentException("invalid base32 character")
            }
        }
        require(length > 0) { "empty base32 secret" }
        require(padding == 0 || (padding < 8 && (length + padding) % 8 == 0)) { "invalid base32 padding" }
        val unusedBits = when (length % 8) {
            0 -> 0
            2 -> 2
            4 -> 4
            5 -> 1
            7 -> 3
            else -> throw IllegalArgumentException("invalid base32 length")
        }
        require((lastValue and ((1 shl unusedBits) - 1)) == 0) { "nonzero base32 trailing bits" }
        return decode(encoded)
    }
}
