package ai.passman.platform.repository

import ai.passman.logging.KLogger
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.user.exception.AuthFailure
import ai.passman.domain.user.models.BiometricAvailability
import ai.passman.domain.user.models.BiometricUnlockState
import ai.passman.platform.prefs.BiometricUnlockStore
import ai.passman.platform.service.BioAuthFailure
import ai.passman.platform.service.BioAuthService
import kotlinx.coroutines.CancellationException

/**
 * The policy around [BioAuthService]: which account owns which key, when an enrolment is thrown
 * away, and what the user is told when a prompt does not produce a password.
 *
 * Kept apart from both the platform service and [LocalUserRepository] because it is the only part
 * of biometric unlock that is *decidable* — everything below it needs a fingerprint sensor and
 * everything above it needs a keyring and a vault. All of the behaviour worth pinning lives here.
 *
 * ## What is wrapped, and why it is the master password
 *
 * The obvious alternative is to wrap the device master key and skip the KDF on a biometric login.
 * It would be faster and it would be worse: the login path would fork, and the biometric fork would
 * be the one that never runs the credential check, never upgrades a legacy KDF, and never resumes
 * an interrupted password change. Wrapping the password the user typed means the fork rejoins
 * immediately — [LocalUserRepository.bioLogin] hands the recovered string to the ordinary
 * `login`, and every invariant that path already has applies unchanged.
 *
 * It also fails safe in the one case that matters. If the master password is changed on another
 * device and this device's vault syncs, the wrapped copy is stale; the recovered string simply
 * fails the ordinary credential check and the user is asked to type it. A wrapped master *key*
 * would have been accepted.
 */
class BiometricUnlock(
    private val bioAuthService: BioAuthService,
    private val store: BiometricUnlockStore,
) {

    /**
     * Also where an enrolment this platform can no longer enforce gets destroyed.
     *
     * It cannot wait for the next [unlock]: an unenforceable platform reports no hardware, which
     * hides the button, so the unlock that would have retired the blob never happens and a sealed
     * master password nothing is guarding stays on disk indefinitely. This is the first thing the
     * login screen asks about an account, so it is where the account gets cleaned up.
     *
     * Keyed on [BioAuthService.enrolmentsAreEnforceable] and deliberately not on availability. A
     * closed laptop lid reports no hardware too, and destroying a working enrolment because someone
     * docked their machine would be a bug of the same shape as the one this prevents, pointed the
     * other way.
     */
    suspend fun state(username: String): BiometricUnlockState {
        val enrolled = store.read(username) != null
        if (enrolled && !enforceable()) {
            KLogger.e { "biometric unlock: this platform can no longer enforce enrolments; destroying $username's" }
            clear(username)
            return BiometricUnlockState(availability = availability(), enrolled = false)
        }
        return BiometricUnlockState(availability = availability(), enrolled = enrolled)
    }

    /** A failure to decide is answered "enforceable": no unverified answer may destroy an enrolment. */
    private suspend fun enforceable(): Boolean =
        runCatching { bioAuthService.enrolmentsAreEnforceable() }
            .onFailure {
                if (it is CancellationException) throw it
                KLogger.e(it) { "biometric unlock: could not tell whether enrolments are enforceable" }
            }
            .getOrDefault(true)

    /** The device half of [state], for callers with no account to ask about yet. */
    suspend fun availability(): BiometricAvailability = bioAuthService.canAuthenticate()

    /**
     * Seal [masterPassword] under a fresh biometric-gated key for [username].
     *
     * Callers must already have verified [masterPassword]; this deliberately does not, because the
     * check belongs where the stored credential and the hasher live, and duplicating it here would
     * mean two implementations of "is this the right password" that can drift apart.
     */
    suspend fun enroll(username: String, masterPassword: String): Outcome<Unit> {
        val availability = bioAuthService.canAuthenticate()
        if (availability != BiometricAvailability.Available) return availability.asError()

        val secret = masterPassword.encodeToByteArray()
        return try {
            when (val outcome = bioAuthService.enroll(alias(username), secret)) {
                is BioAuthService.EnrollOutcome.Enrolled -> {
                    store.write(username, outcome.wrapped)
                    KLogger.d { "biometric unlock: enrolled $username" }
                    Outcome.Success(Unit)
                }
                is BioAuthService.EnrollOutcome.Failed -> {
                    // A half-made enrolment is worse than none: the key may exist with nothing
                    // stored against it, or a previous enrolment's blob may now outlive the key
                    // that enroll() replaced. Clear both ends before reporting.
                    clear(username)
                    outcome.reason.asError()
                }
            }
        } finally {
            secret.fill(0)
        }
    }

    /**
     * Recover [username]'s master password. The prompt is the only way to reach the key, so a
     * success here is a statement about hardware, not about a callback the app chose to believe.
     */
    suspend fun unlock(username: String): Outcome<String> {
        val wrapped = store.read(username)
            ?: return Outcome.Error("Biometric unlock is not set up for this account", AuthFailure.BioAuthNotSetUp)

        val availability = bioAuthService.canAuthenticate()
        if (availability != BiometricAvailability.Available) return availability.asError()

        return when (val outcome = bioAuthService.unlock(alias(username), wrapped)) {
            is BioAuthService.UnlockOutcome.Unlocked -> {
                val secret = outcome.secret
                try {
                    Outcome.Success(secret.decodeToString())
                } finally {
                    secret.fill(0)
                }
            }
            is BioAuthService.UnlockOutcome.Failed -> {
                // The invalidated case is the security property doing its job, so the enrolment is
                // retired here rather than left to rot: leaving the blob behind would keep offering
                // a button that cannot work, and would keep a copy of the master password on disk
                // for a key that no longer exists.
                if (outcome.reason == BioAuthFailure.PermanentlyInvalidated) clear(username)
                outcome.reason.asError()
            }
        }
    }

    /**
     * Forget [username]'s enrolment: the stored blob first, then the key.
     *
     * That order is not arbitrary. Blob-then-key means the worst interruption leaves a key nothing
     * points at, which is inert; key-then-blob leaves a blob that looks like a working enrolment and
     * fails at the sensor.
     *
     * @return whether the enrolment is genuinely gone. **Callers that retire an enrolment because
     * the sealed password is no longer the right one must not ignore this.** A password change
     * commits whether or not this succeeds, and a sealed copy that survives holds the password that
     * was just retired — which, because keyrings are per-device and identity files never sync, is
     * still the live password on the user's other devices.
     */
    suspend fun disable(username: String): Boolean = clear(username)

    /**
     * Whether [username] has already had its one chance to be offered enrolment.
     *
     * A pass-through to the store, kept on this class rather than wiring the store into
     * [LocalUserRepository] as well: everything else about enrolment is decided here, and a second
     * holder of the same preferences file is a second place for the key naming to drift.
     */
    suspend fun enrolmentOffered(username: String): Boolean = store.enrolmentOffered(username)

    suspend fun recordEnrolmentOffered(username: String) = store.recordEnrolmentOffered(username)

    /**
     * @return true only when both halves are gone.
     *
     * The key discard is retried, and the blob removal is not, because they are not equally
     * important. Without the key the blob is inert — it is unopenable ciphertext — so destroying the
     * key is what actually retires an enrolment. A blob left behind with no key is the same inert
     * residue an interrupted [clear] leaves, and the next [unlock] reports
     * [BioAuthFailure.PermanentlyInvalidated] and clears it. A key left behind with a blob still on
     * disk is the dangerous one, and is the case worth a second attempt.
     */
    private suspend fun clear(username: String): Boolean {
        val blobRemoved = runCatching { store.remove(username) }
            .onFailure {
                if (it is CancellationException) throw it
                KLogger.e(it) { "biometric unlock: could not remove the stored enrolment for $username" }
            }
            .isSuccess

        var keyDiscarded = discardKey(username)
        if (!keyDiscarded) {
            keyDiscarded = discardKey(username)
            if (!keyDiscarded) {
                KLogger.e {
                    "biometric unlock: the hardware key for $username survived two discard attempts. " +
                        "If a stored blob also survived, the password it seals is still recoverable " +
                        "with a biometric on this device."
                }
            }
        }
        return blobRemoved && keyDiscarded
    }

    /**
     * Both halves matter: a keystore can fail by throwing *or* by reporting it could not delete.
     * Treating "did not throw" as success is what made an earlier version of this retry unreachable
     * on Android, whose `discard` caught its own failure and returned normally.
     */
    private suspend fun discardKey(username: String): Boolean =
        runCatching { bioAuthService.discard(alias(username)) }
            .onFailure {
                if (it is CancellationException) throw it
                KLogger.e(it) { "biometric unlock: could not discard the hardware key for $username" }
            }
            .getOrDefault(false)

    /**
     * One key per account, under a namespaced alias.
     *
     * The keystore is shared with every other key this app holds, so a bare username would collide
     * with any alias a user happens to pick for a keystore entry — and a collision here silently
     * re-points an account's unlock at somebody else's key.
     */
    private fun alias(username: String) = "$ALIAS_PREFIX$username"

    /**
     * Each case gets a sentence that tells the user what to do, because the login screen shows
     * exactly this string and nothing else. "Auth failed" for all five — which is what the old
     * single failure produced — is indistinguishable from a bug.
     */
    private fun BioAuthFailure.asError(): Outcome.Error = when (this) {
        BioAuthFailure.Cancelled ->
            Outcome.Error("Biometric unlock was cancelled", AuthFailure.BioAuthCancelled)
        BioAuthFailure.Failed ->
            Outcome.Error("Biometric unlock failed. Try again or use your password", AuthFailure.BioAuthFailed)
        BioAuthFailure.Lockout ->
            Outcome.Error("Too many biometric attempts. Sign in with your password", AuthFailure.BioAuthLockedOut)
        BioAuthFailure.PermanentlyInvalidated ->
            Outcome.Error(
                "Biometric unlock was turned off because this device's biometrics changed. " +
                    "Sign in with your password",
                AuthFailure.BioAuthInvalidated,
            )
        BioAuthFailure.Unavailable ->
            Outcome.Error("Biometric unlock is unavailable on this device", AuthFailure.BioAuthUnavailable)
    }

    private fun BiometricAvailability.asError(): Outcome.Error = when (this) {
        BiometricAvailability.NotEnrolled ->
            Outcome.Error("Register a fingerprint or face on this device first", AuthFailure.BioAuthNotEnrolled)
        BiometricAvailability.NoHardware ->
            Outcome.Error("This device has no biometric hardware", AuthFailure.BioAuthUnavailable)
        // Available never reaches here — the callers check for it before asking for a message.
        BiometricAvailability.Available, BiometricAvailability.Unavailable ->
            Outcome.Error("Biometric unlock is unavailable right now", AuthFailure.BioAuthUnavailable)
    }

    private companion object {
        const val ALIAS_PREFIX = "passman.biometric-unlock."
    }
}
