package ai.passman.domain.password.totp

import ai.passman.domain.password.GenerateTotpCode
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class StoredTotpSeedCompatibilityTest {
    private val generate = GenerateTotpCode(epochSeconds = { 1111111109L })

    private data class Fixture(
        val name: String,
        val stored: String,
        val expectedCode: String,
        val periodSeconds: Int,
    )

    // These codes were computed independently of the stored seed reader and generator.
    private val fixtures = listOf(
        Fixture(
            "valid secret after invalid secret",
            "otpauth://totp/Example?secret=!!&SECRET=JBSWY3DPEHPK3PXP",
            "071271", 30,
        ),
        Fixture(
            "uppercase secret last",
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&SECRET=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            "081804", 30,
        ),
        Fixture(
            "lowercase secret last",
            "otpauth://totp/Example?SECRET=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&secret=JBSWY3DPEHPK3PXP",
            "071271", 30,
        ),
        Fixture(
            "last digit count wins",
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=6&DIGITS=8",
            "33071271", 30,
        ),
        Fixture(
            "last period wins",
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&period=30&Period=60",
            "912772", 60,
        ),
        Fixture(
            "last algorithm wins",
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&ALGORITHM=SHA1",
            "071271", 30,
        ),

        Fixture(
            "empty secret last",
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&secret=",
            "071271", 30,
        ),
        Fixture(
            "empty secret first",
            "otpauth://totp/Example?secret=&SECRET=JBSWY3DPEHPK3PXP",
            "071271", 30,
        ),
        Fixture(
            "empty digits last",
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=8&DIGITS=",
            "33071271", 30,
        ),
        Fixture(
            "empty optional parameters",
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=&period=&algorithm=",
            "071271", 30,
        ),

        Fixture("spaced groups", "jbsw y3dp ehpk 3pxp", "071271", 30),
        Fixture("dashed groups", "JBSW-Y3DP-EHPK-3PXP", "071271", 30),
        Fixture("mixed groups", "  jbsw y3dp-ehpk 3pxp  ", "071271", 30),
        Fixture("spaced uri groups", "otpauth://totp/Example?secret=jbsw y3dp ehpk 3pxp", "071271", 30),
        Fixture("dashed uri groups", "otpauth://totp/Example?secret=JBSW-Y3DP-EHPK-3PXP", "071271", 30),
        Fixture("mixed uri groups", "otpauth://totp/Example?secret=  jbsw y3dp-ehpk 3pxp  ", "071271", 30),

        Fixture("padding between groups", "JBSW=Y3DP=EHPK3PXP", "071271", 30),
        Fixture("padding inside a byte", "M=Y", "669050", 30),
        Fixture("leading padding", "=MY", "669050", 30),
        Fixture("surplus padding", "MY==============", "669050", 30),
        Fixture("padding inside a byte in a uri", "otpauth://totp/Example?secret=M=Y", "669050", 30),
        Fixture("padding between uri groups", "otpauth://totp/Example?secret=JBSW=Y3DP=EHPK3PXP", "071271", 30),

        Fixture("nonzero residual bits after one byte", "MZ", "669050", 30),
        Fixture("three base32 characters", "MYA", "669050", 30),
        Fixture("six base32 characters", "MZXW67", "352179", 30),
        Fixture("nine base32 characters", "MZXW6YTB7", "447067", 30),
        Fixture("nonzero residual bits after six bytes", "MZXW6YTBOJ", "401463", 30),
        Fixture("zero residual bits after six bytes", "MZXW6YTBOI", "401463", 30),
    )

    private suspend fun mismatches(cases: List<Fixture>): List<String> =
        cases.mapNotNull { fixture ->
            val actual = generate(fixture.stored)
            if (actual?.code != fixture.expectedCode || actual.periodSeconds != fixture.periodSeconds) {
                fixture.name
            } else {
                null
            }
        }

    @Test
    fun `stored seeds keep their codes and periods`() = runTest {
        assertEquals(emptyList(), mismatches(fixtures))
    }

    @Test
    fun `unreadable stored seeds return null`() = runTest {
        val rejected = mapOf(
            "invalid base32" to "not base32 !!",
            "no complete byte" to "A",
            "invalid last secret" to "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&SECRET=!!",
            "spaces in the last secret override the first" to "otpauth://totp/Example?secret=MY&SECRET=   &digits=6",
            "unsupported last algorithm" to
                "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&ALGORITHM=SHA256",
            "empty secret" to "otpauth://totp/Example?secret=",
        )
        rejected.forEach { (name, stored) -> assertNull(generate(stored), name) }
    }

    @Test
    fun `comparison reports only wrong codes and periods`() = runTest {
        val wrong = listOf(
            Fixture(
                "first secret wins",
                "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&SECRET=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                "071271", 30,
            ),
            Fixture(
                "first digit count wins",
                "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=6&DIGITS=8",
                "071271", 30,
            ),
            Fixture("changed last digit", "MZ", "669051", 30),
            Fixture("wrong period", "JBSWY3DPEHPK3PXP", "071271", 60),
        )
        assertEquals(
            listOf("first secret wins", "first digit count wins", "changed last digit", "wrong period"),
            mismatches(fixtures + wrong),
        )
    }
}
