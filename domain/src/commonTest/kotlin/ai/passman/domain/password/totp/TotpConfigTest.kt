package ai.passman.domain.password.totp

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class TotpConfigTest {
    @Test
    fun `a raw base32 seed gets the RFC defaults`() {
        val config = TotpConfig.parse("JBSWY3DPEHPK3PXP")
        assertContentEquals(Base32.decode("JBSWY3DPEHPK3PXP"), config.secret)
        assertEquals(6, config.digits)
        assertEquals(30, config.periodSeconds)
    }

    @Test
    fun `a raw seed is cleaned like the setup pages show it`() {
        val config = TotpConfig.parse(" jbsw y3dp ehpk 3pxp ")
        assertContentEquals(Base32.decode("JBSWY3DPEHPK3PXP"), config.secret)
    }

    @Test
    fun `an otpauth uri carries its own parameters`() {
        val config = TotpConfig.parse(
            "otpauth://totp/Example:mia@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8&period=60&algorithm=SHA1",
        )
        assertContentEquals(Base32.decode("JBSWY3DPEHPK3PXP"), config.secret)
        assertEquals(8, config.digits)
        assertEquals(60, config.periodSeconds)
    }

    @Test
    fun `uri parameters are optional`() {
        val config = TotpConfig.parse("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP")
        assertEquals(6, config.digits)
        assertEquals(30, config.periodSeconds)
    }

    @Test
    fun `a real-world uri with a percent-encoded label parses`() {
        // Captured from a live camera scan: label and issuer carry %20, the label carries a colon.
        // Neither field feeds code generation, so no percent-decoding is needed or done.
        val config = TotpConfig.parse(
            "otpauth://totp/ACME%20Co:jdoe@example.com?secret=AUSJD7LZ5H27TAC7NW2IJMATDMVDUPUG" +
                "&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30",
        )
        assertContentEquals(Base32.decode("AUSJD7LZ5H27TAC7NW2IJMATDMVDUPUG"), config.secret)
        assertEquals(6, config.digits)
        assertEquals(30, config.periodSeconds)
    }

    @Test
    fun `normalizing a default-parameter uri keeps just the secret`() {
        assertEquals(
            "AUSJD7LZ5H27TAC7NW2IJMATDMVDUPUG",
            TotpConfig.normalizeSeed(
                "otpauth://totp/ACME%20Co:jdoe@example.com?secret=AUSJD7LZ5H27TAC7NW2IJMATDMVDUPUG" +
                    "&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30",
            ),
        )
    }

    @Test
    fun `normalizing keeps the full uri when it carries non-default parameters`() {
        val uri = "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=8"
        assertEquals(uri, TotpConfig.normalizeSeed(uri))
    }

    @Test
    fun `normalizing a raw seed trims it`() {
        assertEquals("JBSWY3DPEHPK3PXP", TotpConfig.normalizeSeed(" JBSWY3DPEHPK3PXP "))
    }

    @Test
    fun `normalizing an invalid seed yields null`() {
        assertEquals(null, TotpConfig.normalizeSeed("not base32 !!"))
        assertEquals(null, TotpConfig.normalizeSeed("otpauth://totp/Example?issuer=NoSecret"))
    }

    @Test
    fun `normalizing refuses duplicate recognised parameters`() {
        val queries = listOf(
            "secret=!!&SECRET=JBSWY3DPEHPK3PXP",
            "secret=JBSWY3DPEHPK3PXP&SECRET=!!",
            "SECRET=JBSWY3DPEHPK3PXP&secret=!!",
            "secret=MY&Secret=MZXQ",
            "secret=MY&secret=MY",
            "secret=MY&algorithm=SHA256&ALGORITHM=SHA1",
            "secret=MY&algorithm=SHA1&Algorithm=SHA1",
            "secret=MY&digits=6&DIGITS=8",
            "secret=MY&digits=6&Digits=6",
            "secret=MY&period=30&Period=60",
            "secret=MY&period=30&PERIOD=30",
        )
        assertEquals(emptyList(), queries.filter { TotpConfig.normalizeSeed("otpauth://totp/a?$it") != null })
    }

    @Test
    fun `empty values still count as duplicates`() {
        val queries = listOf(
            "secret=MY&secret=",
            "secret=&SECRET=MY",
            "secret=&Secret=",
            "secret=MY&algorithm=SHA1&ALGORITHM=",
            "secret=MY&algorithm=&Algorithm=SHA1",
            "secret=MY&algorithm=&algorithm=",
            "secret=MY&digits=8&DIGITS=",
            "secret=MY&digits=&Digits=6",
            "secret=MY&digits=&digits=",
            "secret=MY&period=30&Period=",
            "secret=MY&period=&PERIOD=60",
            "secret=MY&period=&period=",
        )
        assertEquals(emptyList(), queries.filter { TotpConfig.normalizeSeed("otpauth://totp/a?$it") != null })
    }

    private fun assertInvalidBase32(vararg seeds: String) {
        for (seed in seeds) {
            assertNull(TotpConfig.normalizeSeed(seed), seed)
            assertNull(TotpConfig.normalizeSeed("otpauth://totp/a?secret=$seed"), "uri secret $seed")
        }
    }

    @Test
    fun `normalizing refuses misplaced or incorrect padding`() {
        assertInvalidBase32("M=Y", "=MY", "MY=", "MY==============", "MZXW6YTB========")
    }

    @Test
    fun `normalizing refuses impossible base32 lengths`() {
        assertInvalidBase32("MYA", "MZXW6A", "JBSWY3DPE", "MZXW6YTBA")
    }

    @Test
    fun `normalizing refuses nonzero trailing bits`() {
        assertInvalidBase32("MZ", "MZ======", "MZXR", "MZXW7", "MZXW6YR", "MZXW6YTBOJ")
    }

    @Test
    fun `normalizing refuses non-ASCII letters that uppercase to ASCII`() {
        assertInvalidBase32("JB\u017FWY3DPEHPK3PXP")
    }

    @Test
    fun `normalizing accepts padded and unpadded RFC 4648 seeds`() {
        val seeds = listOf("MY======", "MZXQ====", "MZXW6===", "MZXW6YQ=", "MZXW6YTB", "MZXW6YTBOI======")
        for (seed in seeds) {
            assertEquals(seed, TotpConfig.normalizeSeed(seed))
            val unpadded = seed.trimEnd('=')
            assertEquals(unpadded, TotpConfig.normalizeSeed(unpadded))
        }
    }

    @Test
    fun `normalized seeds round-trip through the stored reader`() {
        val digits = "otpauth://totp/a?secret=MY&digits=8"
        val period = "otpauth://totp/a?secret=MZXQ&period=60"
        val inputs = listOf(
            " jbsw y3dp-ehpk 3pxp " to "jbsw y3dp-ehpk 3pxp",
            "MZXW6YTBOI======" to "MZXW6YTBOI======",
            "otpauth://totp/a?secret=MY======&issuer=a&issuer=b" to "MY======",
            "otpauth://totp/a?SECRET=jbsw y3dp-ehpk 3pxp&digits=6&period=30" to "jbsw y3dp-ehpk 3pxp",
            "otpauth://totp/a?secret=MY&digits=&period=&algorithm=" to "MY",
            " $digits " to digits,
            " $period " to period,
        )
        for ((input, expected) in inputs) {
            val normalized = assertNotNull(TotpConfig.normalizeSeed(input), input)
            assertEquals(expected, normalized, input)
            val original = TotpConfig.parse(input)
            val stored = TotpConfig.parse(normalized)
            assertContentEquals(original.secret, stored.secret, input)
            assertEquals(original.digits, stored.digits, input)
            assertEquals(original.periodSeconds, stored.periodSeconds, input)
        }
    }

    @Test
    fun `hotp uris are rejected`() {
        assertFailsWith<IllegalArgumentException> {
            TotpConfig.parse("otpauth://hotp/Example?secret=JBSWY3DPEHPK3PXP&counter=0")
        }
    }

    @Test
    fun `unsupported algorithms are rejected with a clear message`() {
        val failure = assertFailsWith<IllegalArgumentException> {
            TotpConfig.parse("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256")
        }
        assertEquals(true, failure.message?.contains("SHA256"))
    }

    @Test
    fun `a uri without a secret is rejected`() {
        assertFailsWith<IllegalArgumentException> { TotpConfig.parse("otpauth://totp/Example?issuer=Example") }
    }

    @Test
    fun `blank input is rejected`() {
        assertFailsWith<IllegalArgumentException> { TotpConfig.parse("   ") }
    }

    @Test
    fun `out of range digits are rejected`() {
        assertFailsWith<IllegalArgumentException> {
            TotpConfig.parse("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=4")
        }
    }

    /**
     * A one-character secret is non-empty as text and empty as bytes, and the uri branch only ever
     * checked the text. What it produced was worse than a rejection: HmacSha1 zero-extends an empty
     * key to its block size, so the entry showed six digits that rotated on schedule and were never
     * accepted anywhere.
     */
    @Test
    fun `a secret that decodes to no bytes is rejected on both branches`() {
        assertFailsWith<IllegalArgumentException> { TotpConfig.parse("A") }
        assertFailsWith<IllegalArgumentException> { TotpConfig.parse("otpauth://totp/Example?secret=A") }
        assertFailsWith<IllegalArgumentException> { TotpConfig.parse("otpauth://totp/Example?secret=-") }
    }

    /** And a caller constructing one directly cannot skip the check either. */
    @Test
    fun `an empty secret is rejected at construction`() {
        assertFailsWith<IllegalArgumentException> { TotpConfig(ByteArray(0)) }
    }

    @Test
    fun `normalizing a seed that decodes to no bytes yields null`() {
        assertEquals(null, TotpConfig.normalizeSeed("A"))
        assertEquals(null, TotpConfig.normalizeSeed("otpauth://totp/Example?secret=A"))
    }
}
