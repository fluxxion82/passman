package ai.passman.domain.password.totp

import ai.passman.domain.password.GenerateTotpCode
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull

class PastedTotpUriTest {
    private val secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    private val uri = "otpauth://totp/Example?secret=$secret"
    private val eightDigits = "$uri&digits=8"
    private val minutePeriod = "$uri&period=60"

    // RFC 6238 appendix B, SHA1.
    private val vectors = mapOf(
        59L to "94287082",
        1111111109L to "07081804",
        1111111111L to "14050471",
        1234567890L to "89005924",
        2000000000L to "69279037",
        20000000000L to "65353130",
    )

    private data class Fixture(
        val name: String,
        val uri: String,
        val stored: String = assertNotNull(TotpConfig.normalizeSeed(uri), name),
        val digits: Int = 6,
        val periodSeconds: Int = 30,
    )

    private suspend fun mismatches(cases: List<Fixture>): List<String> =
        cases.filter { fixture ->
            vectors.any { (time, code) ->
                // Keep the RFC counter and offset within the period even for 60-second steps.
                val offset = (time % 30).toInt()
                val now = (time / 30) * fixture.periodSeconds + offset
                val generate = GenerateTotpCode(epochSeconds = { now })
                val original = generate(fixture.uri)
                val stored = generate(fixture.stored)
                val expected = GenerateTotpCode.TotpCode(
                    code = code.takeLast(fixture.digits),
                    secondsRemaining = fixture.periodSeconds - offset,
                    periodSeconds = fixture.periodSeconds,
                )
                stored != original || stored != expected
            }
        }.map { it.name }

    @Test
    fun `default uris stored as bare secrets keep their codes and countdowns`() = runTest {
        val cases = listOf(
            Fixture("secret only", uri),
            Fixture("explicit defaults", "$uri&algorithm=SHA1&digits=6&period=30"),
            Fixture(
                "encoded label and issuer",
                "otpauth://totp/ACME%20Co%3Amia%40example.com?secret=$secret&issuer=ACME%20Co&image=logo.png",
            ),
            Fixture("empty optional values", "$uri&algorithm=&digits=&period="),
            Fixture(
                "mixed case keys and spaced secret",
                "otpauth://totp/Example?SeCrEt=gezd gnbv gy3t qojq gezd gnbv gy3t qojq" +
                    "&DiGiTs=6&Period=30&Algorithm=SHA1",
            ),
        )
        cases.forEach { assertFalse(it.stored.startsWith("otpauth://", ignoreCase = true), it.name) }
        assertEquals(emptyList(), mismatches(cases))
    }

    @Test
    fun `non-default digits or period keep the full uri and its codes and countdowns`() = runTest {
        val cases = listOf(
            Fixture("eight digits", eightDigits, digits = 8),
            Fixture("minute period", minutePeriod, periodSeconds = 60),
        )
        cases.forEach { assertEquals(it.uri, it.stored, it.name) }
        assertEquals(emptyList(), mismatches(cases))
    }

    @Test
    fun `comparison reports only lost parameters and changed secrets`() = runTest {
        val cases = listOf(
            Fixture("unchanged secret", uri, secret),
            Fixture("lost digits", eightDigits, secret, digits = 8),
            Fixture("lost period", minutePeriod, secret, periodSeconds = 60),
            Fixture("changed secret", uri, secret.replaceFirst('G', 'H')),
        )
        assertEquals(listOf("lost digits", "lost period", "changed secret"), mismatches(cases))
    }
}
