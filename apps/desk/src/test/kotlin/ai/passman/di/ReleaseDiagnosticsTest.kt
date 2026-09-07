package ai.passman.di

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertTrue

/** Pins the two attributes an unreadable release stack trace depends on. */
class ReleaseDiagnosticsTest {

    @Test
    fun `release stack traces keep line numbers without keeping source file names`() {
        val rules = Files
            .readAllLines(repositoryRoot().resolve("apps/droid/proguard-rules.pro"), StandardCharsets.UTF_8)
            .map { it.trim() }

        assertTrue(
            rules.any { it == "-keepattributes SourceFile,LineNumberTable" },
            "release stack traces carry no line numbers without this; a closed-track crash is unreadable",
        )
        assertTrue(
            rules.any { it == "-renamesourcefileattribute SourceFile" },
            "keeping SourceFile without renaming it de-obfuscates class identity for free",
        )
    }

    private fun repositoryRoot(): Path = generateSequence(Path.of("").toAbsolutePath()) { it.parent }
        .first { it.resolve("build-logic").toFile().isDirectory && it.resolve("settings.gradle.kts").toFile().isFile }
}
