package ai.passman.repo.keystore

// All stores use the same throwaway keys generated solely for this test on OpenJDK 21 with BC 1.87.
// Keep the desktop and device copies identical so both platforms reopen exactly the same bags.
internal object Pkcs12Fixtures {
    const val STORE_PASSWORD = "fixture-store"
    const val ENTRY_PASSWORD = "fixture-entry"
    const val WRONG_PASSWORD = "wrong"

    val keyHashes = mapOf(
        "rsa" to "YVxa+5CZNKewYlfoFI6IMVr7uooiXKmVW6S/yHuCkS8=",
        "aes" to "nIDHrFnmrieMI5zW5cTkSLTr7cCx3mJspI8zo3cY4h4=",
    )

    private const val SUN =
        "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"

    private const val BC =
        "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"

    private const val SUN_RSA =
        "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"

    private const val SUN_AES =
        "MIIBmwIBAzCCAUUGCSqGSIb3DQEHAaCCATYEggEyMIIBLjCCASoGCSqGSIb3DQEHAaCCARsEggEXMIIBEzCCAQ8GCyqGSIb3" +
        "DQEMCgEFoIHDMIHABgsqhkiG9w0BDAoBAqCBsASBrTCBqjBmBgkqhkiG9w0BBQ0wWTA4BgkqhkiG9w0BBQwwKwQUA2wMItVe" +
        "iu99x1CifubmkXa6zVcCAicQAgEgMAwGCCqGSIb3DQIJBQAwHQYJYIZIAWUDBAEqBBDLCLSshefFFiiauWxmTRU1BECjMOkK" +
        "V0GUCX3HO94OMwbm641GteXxDL93y+ABq51gf95D3Th7MyYACKJQF3vcVGkuiFaKBjFZMvsKHCuNSIdjMTowFQYJKoZIhvcN" +
        "AQkUMQgeBgBhAGUAczAhBgkqhkiG9w0BCRUxFAQSVGltZSAxNzk4MDI3MDcxNzU2ME0wMTANBglghkgBZQMEAgEFAAQgvTNa" +
        "uRkEfA2VpRXwmrMoj5V5ENEBlxtmGi2NlA9XNY8EFJqObr6BwnMYMq6RU9UDw6PMmHagAgInEA=="

    class Fixture(
        val name: String,
        val encoded: String,
        val entryPassword: String,
        val aliases: Set<String>,
        val loadsWithBc: Boolean,
    )

    val sunMixed = Fixture("SUN-mixed", SUN, ENTRY_PASSWORD, setOf("rsa", "aes"), loadsWithBc = false)
    val bcMixed = Fixture("BC-mixed", BC, ENTRY_PASSWORD, setOf("rsa", "aes"), loadsWithBc = true)
    val sunRsa = Fixture("SUN-rsa", SUN_RSA, STORE_PASSWORD, setOf("rsa"), loadsWithBc = true)
    val sunAes = Fixture("SUN-aes", SUN_AES, STORE_PASSWORD, setOf("aes"), loadsWithBc = false)
    val stores = listOf(sunMixed, bcMixed, sunRsa, sunAes)

    // This offset is inside encrypted key bytes in all four fixtures, clear of the ASN.1 headers.
    fun tampered(bytes: ByteArray): ByteArray = bytes.copyOf().apply {
        this[240] = (this[240].toInt() xor 1).toByte()
    }
}
