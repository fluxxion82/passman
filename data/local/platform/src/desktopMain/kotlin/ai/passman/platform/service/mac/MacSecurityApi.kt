package ai.passman.platform.service.mac

/**
 * The boundary between biometric-unlock policy and macOS's Security framework.
 *
 * Everything above this line is ordinary Kotlin and is tested on any machine, including the Linux
 * CI runner; everything below it is JNA and can only run on a Mac with a Secure Enclave. Splitting
 * there is what lets the decisions — which failure means what, when a key is destroyed, what
 * happens to a half-made enrolment — be tested at all.
 *
 * No CoreFoundation or JNA type crosses this interface. Values in, values out, and failures as data.
 */
internal interface MacSecurityApi {

    /** Whether a Touch ID prompt could run at all, free of any account's enrolment. */
    fun biometryStatus(): BiometryStatus

    /**
     * Create a Secure Enclave key for [tag], replacing any existing one.
     *
     * Does **not** prompt: the biometric gates *use* of the key, not its creation. The ACL is
     * `privateKeyUsage | biometryCurrentSet`, so the key dies if the enrolled fingerprint set
     * changes — the property that stops somebody adding their own finger to a machine they hold.
     */
    fun createKey(tag: String): NativeOutcome<Unit>

    /**
     * Seal [plaintext] to [tag]'s public key.
     *
     * Also promptless — public-key encryption needs no authorisation. Verified on hardware: the
     * ECIES blob is `plaintext + 81` bytes (65-byte uncompressed ephemeral P-256 point, the
     * ciphertext, a 16-byte GCM tag — 100 bytes for a 19-byte payload) with no Touch ID sheet.
     */
    fun seal(tag: String, plaintext: ByteArray): NativeOutcome<ByteArray>

    /**
     * Open [blob] with [tag]'s private key. **This is the call that prompts**, and it is the only
     * observable success: there is no callback to believe, because the OS interposes the Touch ID
     * sheet as a precondition of the Enclave operation.
     */
    fun unseal(tag: String, blob: ByteArray, reason: String): NativeOutcome<ByteArray>

    /**
     * Whether this process can actually make the Enclave refuse a key use without a biometric.
     *
     * Not a capability question — a measurement, and it has to be one. `SecKeyCreateRandomKey`
     * accepts an access control with `biometryCurrentSet` and reports success whether or not the
     * constraint is kept: against the legacy keychain the ACL is silently dropped, the stored key
     * carries no access control at all, and every later decrypt succeeds with no prompt. Nothing in
     * the creation path says so. The only honest way to know is to build a key exactly as [enroll]
     * does, seal to it, and try to open it with interaction refused — a key that is genuinely gated
     * cannot be opened that way, and one that is not opens immediately.
     *
     * Promptless in both outcomes, because interaction is refused rather than merely unlikely.
     *
     * False means this build cannot offer biometric unlock at all. It is not a degraded mode: a
     * sealed master password behind an ungated key is a copy of the password with a prompt drawn
     * over it, which is exactly the arrangement [ai.passman.platform.service.BioAuthService] was
     * rewritten to stop the app from shipping.
     */
    fun biometricGateEnforced(): Boolean

    /** Destroy [tag]'s key. True when it is gone, including when there was nothing to delete. */
    fun deleteKey(tag: String): Boolean

    /**
     * An opaque value that changes when the enrolled biometric set changes, or null if it cannot be
     * read.
     *
     * Used only to *classify* a failure, never to enforce one. The Secure Enclave enforces
     * `biometryCurrentSet` itself, and the error it returns for a dead ACL is ambiguous — commonly
     * the same code as an ordinary mismatch — so this is what lets a retired enrolment be reported
     * as retired rather than as "try again". An attacker skipping the comparison gains nothing: the
     * Enclave still refuses the decrypt.
     */
    fun biometryStateHash(): ByteArray?
}

/** Why a prompt could not run, in the shape [ai.passman.domain.user.models.BiometricAvailability] wants. */
internal enum class BiometryStatus {
    Available,

    /** Hardware exists and the user has registered nothing with the OS. */
    NotEnrolled,

    /** No Touch ID hardware — an Intel Mac without a T2, or a desktop with no Touch ID keyboard. */
    NoHardware,

    /** Temporarily refused: sensor lockout, no passcode set, or the platform said no. */
    Unavailable,
}

/**
 * A native call's result, with failures carried as data rather than as exceptions.
 *
 * [domain] and [code] are the CFError pair. They are kept apart rather than flattened to a message
 * because the mapping onto a user-facing failure is by *domain first, then code* — LocalAuthentication
 * and OSStatus both use small negative integers and they do not mean the same things.
 */
internal sealed interface NativeOutcome<out T> {
    data class Success<T>(val value: T) : NativeOutcome<T>
    data class Failure(val domain: String, val code: Long, val message: String?) : NativeOutcome<Nothing>
}
