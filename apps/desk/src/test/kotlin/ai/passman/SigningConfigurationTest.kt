package ai.passman

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Pins the shape of the macOS signing providers in `apps/desk/build.gradle.kts`, where declaring
 * `provisioningProfile` between `signingKeychain` and its `.orElse` lines handed it those lines: it
 * read `PASSMAN_SIGNING_KEYCHAIN` and defaulted to a keychain path.
 */
class SigningConfigurationTest {

    @Test
    fun `each signing property falls back to the env var of the same name`() {
        val mismatched = signingChains().mapNotNull { (property, chain) ->
            val expected = envNameFor(property)
            val declared = ENV_LOOKUP.find(chain)?.groupValues?.get(1)
            "$property -> ${declared ?: "no env fallback"} (expected $expected)".takeIf { declared != expected }
        }
        assertEquals(emptyList(), mismatched)
    }

    @Test
    fun `no signing property has a hardcoded default`() {
        val defaulted = signingChains()
            .filter { (_, chain) -> LITERAL_DEFAULT.containsMatchIn(chain) }
            .map { (property, _) -> property }
        assertEquals(emptyList(), defaulted, "absent is the only honest value for an unset credential")
    }

    @Test
    fun `the provisioning profile is one of them`() {
        // The other two tests pass vacuously if the declaration is renamed or removed.
        assertTrue(signingChains().any { (property, _) -> property == "passmanProvisioningProfile" })
    }

    /** Each `passmanX` provider declaration paired with the full text of its `.orElse` chain. */
    private fun signingChains(): List<Pair<String, String>> {
        val lines = Files.readAllLines(buildScript(), StandardCharsets.UTF_8)
        return lines.mapIndexedNotNull { index, line ->
            val property = DECLARATION.find(line)?.groupValues?.get(1) ?: return@mapIndexedNotNull null
            // Cruder than the parser: a comment inside a chain ends it here, which can only over-report.
            val continuation = lines.drop(index + 1).takeWhile { it.trimStart().startsWith(".") }
            property to (line + continuation.joinToString(""))
        }
    }

    private fun envNameFor(property: String): String = property
        .removePrefix("passman")
        .replace(Regex("(?<=.)(?=\\p{Lu})"), "_")
        .uppercase()
        .let { "PASSMAN_$it" }

    private fun buildScript(): Path = generateSequence(Path.of("").toAbsolutePath()) { it.parent }
        .first { it.resolve("build-logic").toFile().isDirectory && it.resolve("settings.gradle.kts").toFile().isFile }
        .resolve("apps/desk/build.gradle.kts")

    private companion object {
        val DECLARATION = Regex("""providers\.gradleProperty\("(passman\p{Lu}\w*)"\)""")
        val ENV_LOOKUP = Regex("""providers\.environmentVariable\("(\w+)"\)""")
        val LITERAL_DEFAULT = Regex("\\.orElse\\(\"")
    }
}
