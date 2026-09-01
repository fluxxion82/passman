package ai.passman.platform.service.mac

import ai.passman.domain.user.models.BiometricAvailability
import ai.passman.platform.service.BioAuthFailure
import ai.passman.platform.service.BioAuthService
import ai.passman.platform.service.WrappedSecret
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * A machine where the Enclave accepts `biometryCurrentSet` and then never enforces it.
 *
 * That machine is every unsigned build of this app. `SecKeyCreateRandomKey` takes the access
 * control and reports success; the legacy keychain — the only one a process without the
 * data-protection entitlement can reach — stores the key with no access control at all, and every
 * later decrypt succeeds with no prompt. Verified on hardware: a key created with
 * `biometryCurrentSet` opened with interaction explicitly refused.
 *
 * Nothing in the creation path reports this, which is why the service measures it instead of
 * assuming it. These tests pin what it does with the answer, because the failure being prevented is
 * the worst kind this feature has: a fingerprint prompt over a password that was never protected.
 */
class MacosBioAuthGateTest {

    private val api = FakeMacSecurityApi().apply { gateEnforced = false }
    private val state = InMemoryBiometryState()
    private val service = MacosBioAuthService(api, state)

    private val alias = "passman.biometric-unlock.ster"
    private val secret = "correct horse battery staple".encodeToByteArray()

    /** The row is hidden rather than offered — no press of it could ever succeed. */
    @Test
    fun `an unenforceable gate is reported as no hardware`() = runBlocking {
        assertEquals(BiometricAvailability.NoHardware, service.canAuthenticate())
    }

    /** Even though the sensor itself is present and working. */
    @Test
    fun `the sensor being available does not make the gate enforceable`() = runBlocking {
        api.status = BiometryStatus.Available

        assertEquals(BiometricAvailability.NoHardware, service.canAuthenticate())
    }

    @Test
    fun `enrolment is refused rather than made unprotected`() = runBlocking {
        val outcome = service.enroll(alias, secret.copyOf())

        assertIs<BioAuthService.EnrollOutcome.Failed>(outcome)
        assertEquals(BioAuthFailure.Unavailable, outcome.reason)
    }

    /** Nothing left behind: no key, and no snapshot pointing at one. */
    @Test
    fun `a refused enrolment leaves no key`() = runBlocking {
        service.enroll(alias, secret.copyOf())

        assertFalse(api.hasKey(alias), "a key created here would guard nothing")
    }

    /**
     * The case that matters most: an enrolment made by a build that did not check.
     *
     * One Enclave throughout, and the gate flipped between enrolling and unlocking — which is
     * exactly the upgrade path, the same machine and the same stored blob, now measured. Two fakes
     * would not test this: the second would simply not hold the key, and the unlock would fail as
     * missing rather than as unguarded.
     *
     * That blob is a copy of the master password under a key anything can use. Refusing to open it
     * is not enough — it has to be destroyed, or it sits on disk being trusted.
     */
    @Test
    fun `an enrolment from before the check is destroyed rather than used`() = runBlocking {
        api.gateEnforced = true
        val made = assertIs<BioAuthService.EnrollOutcome.Enrolled>(
            MacosBioAuthService(api, state).enroll(alias, secret.copyOf()),
        )
        api.gateEnforced = false

        val outcome = MacosBioAuthService(api, state).unlock(alias, made.wrapped)

        assertIs<BioAuthService.UnlockOutcome.Failed>(outcome)
        assertEquals(BioAuthFailure.PermanentlyInvalidated, outcome.reason)
        assertTrue(alias in api.deleted, "the key must be destroyed, not merely refused")
        assertFalse(api.hasKey(alias), "a key left here is still usable by anything that finds it")
    }

    /** The unseal must never run: reaching it means the plaintext came back unprotected. */
    @Test
    fun `no unseal is attempted when the gate is not enforced`() = runBlocking {
        api.gateEnforced = true
        val made = assertIs<BioAuthService.EnrollOutcome.Enrolled>(
            MacosBioAuthService(api, state).enroll(alias, secret.copyOf()),
        )
        api.gateEnforced = false

        MacosBioAuthService(api, state).unlock(alias, made.wrapped)

        assertTrue(api.unsealReasons.isEmpty(), "an unseal here would have opened an unguarded key")
    }

    /** And with a real gate, none of the above fires. */
    @Test
    fun `an enforced gate enrols normally`() = runBlocking {
        val enforcing = MacosBioAuthService(FakeMacSecurityApi().also { it.gateEnforced = true }, state)

        assertEquals(BiometricAvailability.Available, enforcing.canAuthenticate())
        assertIs<BioAuthService.EnrollOutcome.Enrolled>(enforcing.enroll(alias, secret.copyOf()))
        Unit
    }
}
