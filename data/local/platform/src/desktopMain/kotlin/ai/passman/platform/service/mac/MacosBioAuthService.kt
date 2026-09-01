package ai.passman.platform.service.mac

import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.user.models.BiometricAvailability
import ai.passman.logging.KLogger
import ai.passman.platform.service.BioAuthFailure
import ai.passman.platform.service.BioAuthService
import ai.passman.platform.service.WrappedSecret
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** CFError domains. Classification is by domain first: both use small negative integers. */
internal const val LA_DOMAIN = "com.apple.LocalAuthentication"
internal const val OS_STATUS_DOMAIN = "NSOSStatusErrorDomain"

internal const val ERR_SEC_ITEM_NOT_FOUND = -25300L

/**
 * The ambiguous one. A key whose `biometryCurrentSet` ACL can no longer be satisfied reports this,
 * and so does an ordinary "that was the wrong finger" — which is why invalidation is classified from
 * the recorded biometric state rather than from the error.
 */
internal const val ERR_SEC_AUTH_FAILED = -25293L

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
    /**
     * Keeps one build's Enclave keys out of another's.
     *
     * Every other piece of per-variant state is already separated — data directory, preferences
     * node, credential-store master key — but a keychain access group is granted by entitlement and
     * both variants ship the same one, so the key tag is the only thing left that could collide.
     * It would, too: the tag is `passman.biometric-unlock.<username>`, and the same account name
     * exists in both vaults. Enrolling in one build would then replace the other's key and silently
     * retire an enrolment in a vault it has no business touching.
     */
    private val keyNamespace: String = "",
) : BioAuthService {

    /** Serialises enrolment per instance; see [enroll] for the interleaving it prevents. */
    private val enrolLock = Mutex()

    /**
     * Whether the Enclave will actually refuse this build's key use without a biometric.
     *
     * Measured once — it is a property of how this process is signed and which keychain it can
     * reach, neither of which changes while it runs — and measured at all because
     * `SecKeyCreateRandomKey` reports success for a key whose access control was thrown away. See
     * [MacSecurityApi.biometricGateEnforced].
     */
    private val gateEnforced: Boolean by lazy { api.biometricGateEnforced() }

    override suspend fun enrolmentsAreEnforceable(): Boolean = onIo { gateEnforced }

    override suspend fun canAuthenticate(): BiometricAvailability = onIo {
        // NoHardware rather than Unavailable, for the reason DesktopBioAuthService gives: there is
        // nothing to try later. A build that cannot hold the access control will not start being
        // able to, so the settings row is hidden rather than left there to fail on every press.
        // The Touch ID sensor is real; what is missing is this process's ability to make it matter.
        if (!gateEnforced) return@onIo BiometricAvailability.NoHardware
        when (api.biometryStatus()) {
            BiometryStatus.Available -> BiometricAvailability.Available
            BiometryStatus.NotEnrolled -> BiometricAvailability.NotEnrolled
            BiometryStatus.NoHardware -> BiometricAvailability.NoHardware
            BiometryStatus.Unavailable -> BiometricAvailability.Unavailable
        }
    }

    override suspend fun enroll(alias: String, secret: ByteArray): BioAuthService.EnrollOutcome = onIo {
        // Serialised per alias. Two enrolments racing on one account can otherwise interleave so
        // that the first seals against the second's replacement key, and a cleanup by the second
        // then leaves the first holding ciphertext for a key that no longer exists — an enrolment
        // that looks made and can never open.
        enrolLock.withLock {
            // Refused rather than made unprotected. An enrolment here would seal the master password
            // under a key anything can use, and hand the user a fingerprint prompt as evidence that
            // it could not.
            if (!gateEnforced) return@withLock BioAuthService.EnrollOutcome.Failed(BioAuthFailure.Unavailable)

            // Read before anything is created. Without a baseline there is no way to tell later
            // that the fingerprint set changed, and a dead enrolment would report itself as
            // "try again" forever — see [unlock].
            val baseline = api.biometryStateHash()
                ?: return@withLock BioAuthService.EnrollOutcome.Failed(BioAuthFailure.Unavailable)

            when (val created = api.createKey(tag(alias))) {
                is NativeOutcome.Failure -> {
                    // Deliberately no teardown. A failed create means no new key exists, so there is
                    // nothing of ours to clean up — and deleting the alias here would destroy the
                    // *previous*, working key when the failure happened before it was replaced.
                    KLogger.e { "biometric unlock: could not create a key (${created.domain} ${created.code})" }
                    return@withLock BioAuthService.EnrollOutcome.Failed(created.asBioAuthFailure())
                }
                is NativeOutcome.Success -> Unit
            }

            when (val sealed = api.seal(tag(alias), secret)) {
                is NativeOutcome.Failure -> failedEnroll(alias, sealed)
                is NativeOutcome.Success -> {
                    // Every failure past this point tears the key down, because from here a key
                    // exists and an enrolment that cannot be completed must not leave one behind.
                    val stored = runCatching { stateStore.write(alias, baseline) }
                    if (stored.isFailure) {
                        retire(alias)
                        KLogger.e { "biometric unlock: could not record the biometric state" }
                        return@withLock BioAuthService.EnrollOutcome.Failed(BioAuthFailure.Unavailable)
                    }
                    // No IV: macOS ECIES derives its nonce inside the KDF, so the whole sealed form
                    // is the ciphertext. The empty array is what the store round-trips.
                    BioAuthService.EnrollOutcome.Enrolled(WrappedSecret(sealed.value, ByteArray(0)))
                }
            }
        }
    }

    override suspend fun unlock(alias: String, wrapped: WrappedSecret): BioAuthService.UnlockOutcome = onIo {
        // Checked before prompting, so a user whose enrolment is already dead is told so rather than
        // asked for a fingerprint that cannot help. Only a *positive* mismatch counts: an unreadable
        // state is not a changed one, and retiring on it would destroy a working enrolment.
        // A missing baseline means this enrolment predates the snapshot or its store was lost;
        // either way invalidation can no longer be told from an ordinary failure, and an enrolment
        // that can never report itself retired is worse than one asked to be made again.
        // An enrolment made before this build could tell — the gate was assumed, not measured — is
        // a sealed copy of the master password with nothing guarding it. Destroyed rather than
        // offered, and destroyed rather than merely refused, because leaving it costs the user a
        // secret they believe is protected.
        if (!gateEnforced) {
            KLogger.e { "biometric unlock: this build cannot enforce the biometric; retiring this enrolment" }
            retire(alias)
            return@onIo BioAuthService.UnlockOutcome.Failed(BioAuthFailure.PermanentlyInvalidated)
        }

        val recorded = stateStore.read(alias)
        val current = api.biometryStateHash()
        if (recorded == null) {
            KLogger.w { "biometric unlock: no recorded biometric state for this enrolment; retiring it" }
            retire(alias)
            return@onIo BioAuthService.UnlockOutcome.Failed(BioAuthFailure.PermanentlyInvalidated)
        }
        if (current != null && !recorded.contentEquals(current)) {
            KLogger.i { "biometric unlock: the enrolled biometric set changed; retiring this enrolment" }
            retire(alias)
            return@onIo BioAuthService.UnlockOutcome.Failed(BioAuthFailure.PermanentlyInvalidated)
        }

        when (val opened = api.unseal(tag(alias), wrapped.ciphertext, PROMPT_REASON)) {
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
    /**
     * The Enclave tag for [alias]. The state store is *not* namespaced here — it already lives in a
     * per-variant preferences node, so adding a second qualifier would only make the key longer.
     */
    private fun tag(alias: String): String = "$keyNamespace$alias"

    private fun retire(alias: String): Boolean {
        val gone = api.deleteKey(tag(alias))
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

    private suspend fun <T> onIo(block: suspend () -> T): T =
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
