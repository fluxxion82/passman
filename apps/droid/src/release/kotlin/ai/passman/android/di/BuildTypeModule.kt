package ai.passman.android.di

import org.koin.dsl.module

/**
 * A release build registers no [ai.passman.logging.Logger]. KLogger therefore has no sink and never
 * evaluates its lazy messages.
 *
 * This is a re-decision, not an inherited default. Binding a WARNING-threshold sink here was
 * proposed so that a closed-track failure would be diagnosable at all; the WARNING and ERROR call
 * sites a release build can reach were enumerated first, and they carry too much. The figures below
 * are a recount, done twice independently:
 *
 *  - 225 reachable sites — 43 warnings, 182 errors — across the domain, data and presentation
 *    modules, excluding the iOS, JS and desktop source sets an Android build never compiles.
 *  - 26 interpolate the account name. Directly as `$username`/`$user`, and indirectly through
 *    `$keystoreName`, `${target.name}` and `${backup.name}` — but only on the identity-store path,
 *    where the file is `<user>.pfx`. The same interpolations name a user-created keystore
 *    elsewhere, and there they are a label, not an account. A release build is not debuggable, so
 *    that name is not otherwise readable from an ordinary device: a sink would widen its exposure,
 *    not merely repeat it.
 *  - 25 interpolate a user-chosen label or a vault identifier — keystore names, imported file
 *    names, PGP key ring file names, key aliases, password entry UUIDs.
 *  - 6 interpolate an absolute path under the app's own data directory.
 *  - 17 interpolate `${it.message}` or `${outcome.message}`, whose content is whatever
 *    BouncyCastle, the JCE provider or the filesystem put there.
 *  - 158 pass a throwable. [ai.passman.logging.android.AndroidLogger] hands it to `Log.w`/`Log.e`,
 *    which print `toString()` plus the frames, so a throwable's message reaches logcat whether or
 *    not the call site interpolates it.
 *
 * A priority threshold answers none of that. [ai.passman.logging.MinimumPriorityLogger] filters on
 * priority, never on content, and it filters inside `Logger.log` — after `KLogger.performLog` has
 * already forced the lazy message — so binding it as it stands would additionally forfeit today's
 * property that no message string is ever built. Logcat is app-private, but the bound that gives is
 * the device, not the app: `READ_LOGS` has been off-limits to third-party apps since long before
 * this app's minSdk, yet `adb logcat` and any shared bug report still read a non-debuggable app's
 * output. "Whoever holds the unlocked device, or a bug report taken from it" is not a sufficient
 * bound for the account name and vault labels of a password manager.
 *
 * The diagnostic gap is closed on one half, not both. `proguard-rules.pro` keeps
 * `SourceFile,LineNumberTable` and renames the source file attribute, so an *uncaught* crash now
 * has readable line numbers — and those reach Play Console vitals with no app-side logger, because
 * `DefaultContextFacade`'s `CoroutineExceptionHandler` rethrows. The 182 error sites are the other
 * half: they are caught failures that end in an `Outcome.Failure`, they never crash, and they stay
 * silent in release. Reproducing one still needs a debug build.
 *
 * That map is not private, and this change makes it more useful. `release.yml` publishes the app
 * bundle, and an AAB embeds the R8 map at
 * `BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map` — ~58 MB in the current
 * bundle. Dropping the standalone `mapping.txt` from the release assets therefore withheld nothing,
 * and keeping line numbers adds them to a map anyone can already download. The exposure is
 * accepted rather than overlooked: this repository is public and AGPL-3.0, so the source the map
 * points back to is published in full and obfuscation buys close to nothing against a reader who
 * can simply read `domain/`. If that stops being true — a closed fork, or proprietary code linked
 * in — the map has to be stripped from the published artifact before this rule ships. The GitHub
 * release is created with `--draft`, so nothing is public until a human publishes it, which is
 * where that check belongs.
 *
 * To revisit the sink, the cheap route is a redacting [ai.passman.logging.Logger] that forwards
 * priority, tag, the exception class chain and its stack frames, and never `message`. It needs no
 * edits at the 225 call sites, and it is worth having only because line numbers are now kept:
 * frames alone locate the failure. The expensive route — stripping the account name, the labels and
 * the vault identifiers from every site above, then adding a test that fails when a new one appears
 * — buys message text for roughly 60 edits across 20 files, and is not the one to reach for first.
 *
 * `apps/desk/src/prod/kotlin/ai/passman/di/BuildVariantModule.kt` holds the same policy for desktop,
 * for the same reasons plus one more: its FileLogger persists to disk, with no app-private
 * boundary at all. The two platforms are aligned deliberately, and `LoggingModuleTest` pins both
 * ends so neither can drift alone.
 */
val buildTypeModule = module { }
