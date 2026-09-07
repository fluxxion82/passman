package ai.passman.di

import ai.passman.repo.DesktopProfile
import org.koin.dsl.module

/**
 * Production variant bindings. Compiled in only when the app is built with
 * `-Ppassman.variant=prod`, which packaging tasks require.
 *
 * No [ai.passman.logging.Logger] is registered on purpose. The file logger creates its output file
 * during construction, and even warning and error messages can contain account names, vault paths,
 * or provider text. With no registered logger, KLogger's lazy messages are never evaluated and no
 * log directory or console output is produced.
 *
 * That middle sentence has been measured rather than assumed. Enabling a WARNING-threshold sink for
 * the Android release build was proposed, and a recount of the 225 WARNING/ERROR call sites such a
 * build reaches found 26 that interpolate the account name, 25 a user-chosen label or vault
 * identifier, 6 an absolute path, 17 an exception message, and 158 that pass a throwable whose
 * message the sink prints.
 * `apps/droid/src/release/kotlin/ai/passman/android/di/BuildTypeModule.kt` carries the full result,
 * the conditions for revisiting it, and the redacting-sink route that would not need those call
 * sites edited. Those call sites are the same shared code this app runs, so the two platforms stay
 * aligned: neither registers a sink. Desktop has the stronger case of the two — Android's logcat is
 * at least reachable only from the device, while FileLogger writes a file any other software on the
 * machine can read.
 */
val buildVariantModule = module {
    single { DesktopProfile.Prod }
}
