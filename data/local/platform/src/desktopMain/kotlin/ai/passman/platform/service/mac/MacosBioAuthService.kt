package ai.passman.platform.service.mac

import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.user.models.BiometricAvailability
import ai.passman.logging.KLogger
import ai.passman.platform.service.BioAuthFailure
import ai.passman.platform.service.BioAuthService
import ai.passman.platform.service.WrappedSecret
import kotlinx.coroutines.withContext

/** CFError domains. Classification is by domain first: both use small negative integers. */
internal const val LA_DOMAIN = "com.apple.LocalAuthentication"
internal const val OS_STATUS_DOMAIN = "NSOSStatusErrorDomain"

internal const val ERR_SEC_ITEM_NOT_FOUND = -25300L

/** Where the biometric-state snapshot lives between sessions. Not a secret — a classification hint. */
internal interface BiometryStateStore {
    fun read(alias: String): ByteArray?
    fun write(alias: String, hash: ByteArray)
    fun remove(alias: String)
}

/**
 * Touch ID unlock on macOS: an EC P-256 key in the Secure Enclave that only a live fingerprint can
 * use, sealing a copy of the master password.
 *
 * ## The prompt model is inverted relative to Android, and that is the point
 *
 * Android shows a prompt and the system authorises a `Cipher` through it. Here the app shows nothing:
 * it asks the Enclave to decrypt, and the OS interposes the Touch ID sheet as a **precondition of
 * that operation**. There is no callback to believe or disbelieve, and no code path where a prompt
 * result exists separately from the crypto result. The contract's "the cipher travels through the
 * prompt" is satisfied structurally rather than by discipline.
 *
 * ## Why the legacy keychain
 *
 * Verified on hardware before this was written: Secure Enclave keys do **not** require the
 * data-protection keychain. Asking for it costs an entitlement that plain Developer ID signing
 * cannot carry — claiming `keychain-access-groups` without a provisioning profile gets the process
 * killed at launch, and without it key creation fails `errSecMissingEntitlement (-34018)`. The
 * legacy keychain gives the same Enclave key with the same ACL, unsigned, ad-hoc signed or Developer
 * ID signed alike.
 *
 * That is not a downgrade to nothing. macOS partitions keychain items by the creating app's **team
 * id** on its own, so another developer's binary is outside the partition and cannot use the key
 * silently — it raises a system prompt naming itself. Weaker than a signature-bound ACL, which would
 * refuse outright; stronger than nothing, and it needs no portal work.
 *
 * ## What enforces the guarantees
 *
 * Per-operation authentication and invalidation-on-enrolment-change are both properties of the ACL
 * the Enclave holds (`privateKeyUsage | biometryCurrentSet`), not of anything here. What this class
 * owes is to not undermine them: no cached key reference, no reused authentication context, no
 * "skip the UI" flag. Those live behind [MacSecurityApi], whose implementation documents them.
 */
internal class MacosBioAuthService(
    private val api: MacSecurityApi,
    private val stateStore: BiometryStateStore,
    private val coroutinesContextFacade: CoroutinesContextFacade? = null,
) : BioAuthService {

    override suspend fun canAuthenticate(): BiometricAvailability = onIo {
        when (api.biometryStatus()) {
            BiometryStatus.Available -> BiometricAvailability.Available
            BiometryStatus.NotEnrolled -> BiometricAvailability.NotEnrolled
            BiometryStatus.NoHardware -> BiometricAvailability.NoHardware
            BiometryStatus.Unavailable -> BiometricAvailability.Unavailable
        }
    }

    override suspend fun enroll(alias: String, secret: ByteArray): BioAuthService.EnrollOutcome = onIo {
        when (val created = api.createKey(alias)) {
            is NativeOutcome.Failure -> return@onIo failedEnroll(alias, created)
            is NativeOutcome.Success -> Unit
        }
        when (val sealed = api.seal(alias, secret)) {
            is NativeOutcome.Failure -> failedEnroll(alias, sealed)
            is NativeOutcome.Success -> {
                // Recorded *after* the seal succeeded, so a failed enrolment leaves no state behind
                // claiming a key that was torn down.
                api.biometryStateHash()?.let { stateStore.write(alias, it) }
                // No IV: macOS ECIES derives its nonce inside the KDF, so the whole sealed form is
                // the ciphertext. The empty array is what the store round-trips.
                BioAuthService.EnrollOutcome.Enrolled(WrappedSecret(sealed.value, ByteArray(0)))
            }
        }
    }

    override suspend fun unlock(alias: String, wrapped: WrappedSecret): BioAuthService.UnlockOutcome = onIo {
        // Checked before prompting, so a user whose enrolment is already dead is told so rather than
        // asked for a fingerprint that cannot help. Only a *positive* mismatch counts: an unreadable
        // state is not a changed one, and retiring on it would destroy a working enrolment.
        val recorded = stateStore.read(alias)
        val current = api.biometryStateHash()
        if (recorded != null && current != null && !recorded.contentEquals(current)) {
            KLogger.i { "biometric unlock: the enrolled biometric set changed; retiring this enrolment" }
            retire(alias)
            return@onIo BioAuthService.UnlockOutcome.Failed(BioAuthFailure.PermanentlyInvalidated)
        }

        when (val opened = api.unseal(alias, wrapped.ciphertext, PROMPT_REASON)) {
            is NativeOutcome.Success -> BioAuthService.UnlockOutcome.Unlocked(opened.value)
            is NativeOutcome.Failure -> {
                val reason = opened.asBioAuthFailure()
                if (reason == BioAuthFailure.PermanentlyInvalidated) retire(alias)
                BioAuthService.UnlockOutcome.Failed(reason)
            }
        }
    }

    override suspend fun discard(alias: String): Boolean = onIo { retire(alias) }

    /** Key first, then the state that describes it — state for a key that is gone is only litter. */
    private fun retire(alias: String): Boolean {
        val gone = api.deleteKey(alias)
        stateStore.remove(alias)
        return gone
    }

    private fun failedEnroll(alias: String, failure: NativeOutcome.Failure): BioAuthService.EnrollOutcome {
        // A key with nothing sealed against it is a prompt that can never produce a password, so the
        // half-made enrolment is torn down before the failure is reported.
        retire(alias)
        KLogger.e { "biometric unlock: enrolment failed (${failure.domain} ${failure.code})" }
        return BioAuthService.EnrollOutcome.Failed(failure.asBioAuthFailure())
    }

    private suspend fun <T> onIo(block: () -> T): T =
        coroutinesContextFacade?.let { withContext(it.io) { block() } } ?: block()

    private companion object {
        const val PROMPT_REASON = "unlock your Passman vault"
    }
}

/**
 * The native failure, in the terms the caller acts on.
 *
 * By domain first, then code: LocalAuthentication and OSStatus both use small negative integers and
 * they do not mean the same things. Anything unrecognised is [BioAuthFailure.Failed] — retryable and
 * non-destructive — because a code this build has not been taught about must not be read as
 * "your enrolment is gone".
 */
internal fun NativeOutcome.Failure.asBioAuthFailure(): BioAuthFailure = when (domain) {
    LA_DOMAIN -> when (code) {
        -2L, -4L, -9L -> BioAuthFailure.Cancelled // userCancel, systemCancel, appCancel
        -3L -> BioAuthFailure.Cancelled // userFallback: no fallback under a biometry-only ACL
        -8L -> BioAuthFailure.Lockout // biometryLockout
        -5L, -6L, -7L -> BioAuthFailure.Unavailable // passcodeNotSet, notAvailable, notEnrolled
        else -> BioAuthFailure.Failed // authenticationFailed (-1) and anything new
    }
    OS_STATUS_DOMAIN -> when (code) {
        -128L -> BioAuthFailure.Cancelled // errSecUserCanceled
        ERR_SEC_ITEM_NOT_FOUND -> BioAuthFailure.PermanentlyInvalidated // the blob outlived its key
        -34018L, -25308L -> BioAuthFailure.Unavailable // missing entitlement, interaction not allowed
        else -> BioAuthFailure.Failed // errSecAuthFailed (-25293) among them: keep the enrolment
    }
    else -> BioAuthFailure.Failed
}
