package ai.passman.domain.password.totp

/**
 * A parsed TOTP seed. Accepts what users can actually paste: the raw base32 secret a setup page
 * shows, or the full `otpauth://totp/...` URI behind its QR code.
 */
class TotpConfig(
    val secret: ByteArray,
    val digits: Int = 6,
    val periodSeconds: Int = 30,
) {
    init {
        // Non-empty base32 can decode to no bytes (`secret=A`), and HmacSha1 zero-extends an empty key.
        require(secret.isNotEmpty()) { "TOTP secret decoded to no bytes" }
    }

    companion object {
        /**
         * Validates new typed, pasted or scanned input and returns its storage form, or null.
         * Only a uri with non-default digits or period needs to keep the full query.
         */
        fun normalizeSeed(input: String): String? = try {
            val trimmed = input.trim()
            if (!trimmed.startsWith("otpauth://", ignoreCase = true)) {
                Base32.decodeStrict(trimmed)
                trimmed
            } else {
                val params = strictParameters(totpQuery(trimmed))
                val config = parseParameters(params, Base32::decodeStrict)
                if (config.digits == 6 && config.periodSeconds == 30) params.getValue("secret") else trimmed
            }
        } catch (_: IllegalArgumentException) {
            null
        }

        private fun strictParameters(query: String): Map<String, String> {
            val params = mutableMapOf<String, String>()
            for (param in query.split('&')) {
                val key = param.substringBefore('=').lowercase()
                when (key) {
                    "secret", "algorithm", "digits", "period" -> {
                        require(key !in params) { "duplicate totp parameter $key" }
                        params[key] = param.substringAfter('=', missingDelimiterValue = "")
                    }
                }
            }
            return params.filterValues { it.isNotEmpty() }
        }

        /** Reads stored seeds with legacy base32 rules and the last non-empty value for each key. */
        fun parse(input: String): TotpConfig {
            val trimmed = input.trim()
            require(trimmed.isNotEmpty()) { "TOTP seed is empty" }
            if (!trimmed.startsWith("otpauth://", ignoreCase = true)) {
                return TotpConfig(Base32.decode(trimmed))
            }

            val query = totpQuery(trimmed)
            val params = query.split('&')
                .mapNotNull { param ->
                    val key = param.substringBefore('=')
                    val value = param.substringAfter('=', missingDelimiterValue = "")
                    if (key.isEmpty() || value.isEmpty()) null else key.lowercase() to value
                }
                .toMap()

            return parseParameters(params, Base32::decode)
        }

        private fun totpQuery(trimmed: String): String {
            val afterScheme = trimmed.substring("otpauth://".length)
            val type = afterScheme.substringBefore('/').lowercase()
            require(type == "totp") { "only totp is supported, not $type" }

            return afterScheme.substringAfter('?', missingDelimiterValue = "")
        }

        private fun parseParameters(params: Map<String, String>, decode: (String) -> ByteArray): TotpConfig {
            val secretParam = params["secret"]
            require(!secretParam.isNullOrEmpty()) { "the uri has no secret parameter" }
            params["algorithm"]?.let { algorithm ->
                require(algorithm.equals("SHA1", ignoreCase = true)) { "unsupported algorithm $algorithm" }
            }
            val digits = params["digits"]?.let {
                requireNotNull(it.toIntOrNull()) { "digits is not a number: $it" }
            } ?: 6
            require(digits in 6..8) { "digits must be 6..8, was $digits" }
            val period = params["period"]?.let {
                requireNotNull(it.toIntOrNull()) { "period is not a number: $it" }
            } ?: 30
            require(period > 0) { "period must be positive, was $period" }

            return TotpConfig(decode(secretParam), digits, period)
        }
    }
}
