package ai.passman.platform.service.mac

import ai.passman.domain.user.models.BiometricAvailability
import ai.passman.platform.service.BioAuthFailure
import ai.passman.platform.service.BioAuthService
import ai.passman.platform.service.WrappedSecret
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking

/**
 * The decidable half of Touch ID unlock: which native failure means what, and what happens to a
 * key when an enrolment goes wrong.
 *
 * None of this needs a Mac. That is the point of [MacSecurityApi] — the Enclave calls sit behind it
 * and everything worth pinning sits above.
 */
class MacosBioAuthServiceTest {

    private val alias = "passman.biometric-unlock.alice"
    private val secret = "correct horse battery staple".encodeToByteArray()
    private val api = FakeMacSecurityApi()
    private val state = InMemoryBiometryState()
    private val service = MacosBioAuthService(api, state)

    // --- availability ---------------------------------------------------------------------------

    @Test
    fun `availability maps each platform answer to its own case`() = runBlocking {
        assertEquals(BiometricAvailability.Available, service.canAuthenticate())

        api.status = BiometryStatus.NotEnrolled
        assertEquals(BiometricAvailability.NotEnrolled, service.canAuthenticate())

        api.status = BiometryStatus.NoHardware
        assertEquals(BiometricAvailability.NoHardware, service.canAuthenticate())

        api.status = BiometryStatus.Unavailable
        assertEquals(BiometricAvailability.Unavailable, service.canAuthenticate())
    }

    // --- enrol ----------------------------------------------------------------------------------

    @Test
    fun `enrol seals under a fresh key and the blob opens again`() = runBlocking {
        val enrolled = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))

        val opened = assertIs<BioAuthService.UnlockOutcome.Unlocked>(service.unlock(alias, enrolled.wrapped))
        assertContentEquals(secret, opened.secret)
    }

    /**
     * macOS ECIES carries its nonce inside the ciphertext, so there is no separate IV to store. The
     * empty array is deliberate and the store round-trips it; a caller that assumed a non-empty IV
     * would be wrong on this platform.
     */
    @Test
    fun `the sealed secret carries no separate iv on this platform`() = runBlocking {
        val enrolled = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))

        assertEquals(0, enrolled.wrapped.iv.size)
        assertTrue(enrolled.wrapped.ciphertext.isNotEmpty())
    }

    /**
     * Re-enrolling hands back a blob that opens, and the one it replaced stops opening.
     *
     * Scoped deliberately at what this level can actually decide. Whether the *key* is replaced is
     * settled below [MacSecurityApi] by the keychain, and the fake replaces by construction — so
     * this test would pass against an implementation that accumulated keys, and cannot be read as
     * evidence that none does. It is not idle either: the service still has to seal under the new
     * key and return the new blob rather than the old one.
     *
     * The replacement itself is enforced in `JnaMacSecurityApi.deleteKeyImpl` and checked against
     * real hardware, because that is the only place the behaviour exists.
     */
    @Test
    fun `re-enrolling returns a blob that opens and retires the one before it`() = runBlocking {
        val first = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))
        val second = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))

        // The old blob was sealed to a key that no longer exists.
        val stale = service.unlock(alias, first.wrapped)
        assertIs<BioAuthService.UnlockOutcome.Unlocked>(service.unlock(alias, second.wrapped))
        assertFalse(
            stale is BioAuthService.UnlockOutcome.Unlocked &&
                stale.secret.contentEquals(secret),
            "a blob from the replaced key must not still open",
        )
    }

    /**
     * A half-made enrolment is worse than none: a key with nothing stored against it is a prompt
     * that can never produce a password.
     */
    @Test
    fun `a failed seal leaves no key behind`() = runBlocking {
        api.sealFailure = NativeOutcome.Failure(OS_STATUS_DOMAIN, -25293, "nope")

        assertIs<BioAuthService.EnrollOutcome.Failed>(service.enroll(alias, secret.copyOf()))

        assertFalse(api.hasKey(alias), "the key created for this enrolment has to go with it")
    }

    /**
     * A failed create must not take the enrolment that was already working.
     *
     * The teardown on a failed enrolment exists for a key that *was* made and cannot be completed.
     * A create that never produced one is the opposite case: there is nothing of ours to remove, and
     * removing the alias anyway destroys the previous key — turning a transient failure into a lost
     * enrolment the user must notice and rebuild.
     */
    @Test
    fun `a failed create leaves an existing enrolment alone`() = runBlocking {
        val existing = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))
        api.createFailure = NativeOutcome.Failure(OS_STATUS_DOMAIN, -25293, "transient")

        assertIs<BioAuthService.EnrollOutcome.Failed>(service.enroll(alias, secret.copyOf()))

        api.createFailure = null
        val opened = assertIs<BioAuthService.UnlockOutcome.Unlocked>(service.unlock(alias, existing.wrapped))
        assertContentEquals(secret, opened.secret, "the enrolment that already worked still works")
    }

    /**
     * Past the seal there is a key, so anything that stops the enrolment completing has to take it
     * with it — otherwise the Enclave keeps a key nothing will ever reference.
     */
    @Test
    fun `a failure recording the biometric state tears the key down`() = runBlocking {
        val failing = MacosBioAuthService(api, RefusingStateStore())

        assertIs<BioAuthService.EnrollOutcome.Failed>(failing.enroll(alias, secret.copyOf()))

        assertFalse(api.hasKey(alias), "a key no blob will ever point at must not survive")
    }

    /**
     * Without a baseline the service cannot tell an invalidated key from a wrong finger later, so it
     * refuses rather than making an enrolment that could never report itself retired.
     */
    @Test
    fun `enrolment is refused when the biometric state cannot be read`() = runBlocking {
        api.stateHash = null

        assertIs<BioAuthService.EnrollOutcome.Failed>(service.enroll(alias, secret.copyOf()))
        assertFalse(api.hasKey(alias))
    }

    /** An enrolment with no recorded baseline — from an older build, or a lost store — is retired. */
    @Test
    fun `an enrolment with no recorded state is retired rather than trusted`() = runBlocking {
        val enrolled = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))
        state.remove(alias)

        val outcome = assertIs<BioAuthService.UnlockOutcome.Failed>(service.unlock(alias, enrolled.wrapped))

        assertEquals(BioAuthFailure.PermanentlyInvalidated, outcome.reason)
        assertFalse(api.hasKey(alias))
    }

    @Test
    fun `enrol records the biometric state it was made under`() = runBlocking {
        api.stateHash = byteArrayOf(9, 9)

        assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))

        assertContentEquals(byteArrayOf(9, 9), state.read(alias))
    }

    // --- invalidation ---------------------------------------------------------------------------

    /**
     * The property the whole feature rests on. The Enclave enforces it; this asserts we *report* it
     * correctly, because a dead key reported as "try again" is a button that fails forever.
     */
    @Test
    fun `a changed fingerprint set retires the enrolment`() = runBlocking {
        val enrolled = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))
        api.stateHash = byteArrayOf(4, 5, 6) // the user added a finger

        val outcome = assertIs<BioAuthService.UnlockOutcome.Failed>(service.unlock(alias, enrolled.wrapped))

        assertEquals(BioAuthFailure.PermanentlyInvalidated, outcome.reason)
        assertFalse(api.hasKey(alias), "a key that can never satisfy its ACL again is cleaned up")
    }

    /** A blob whose key is gone is the same situation by a different route. */
    @Test
    fun `a missing key is reported as permanently invalidated`() = runBlocking {
        val enrolled = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))
        api.deleteKey(alias)

        val outcome = assertIs<BioAuthService.UnlockOutcome.Failed>(service.unlock(alias, enrolled.wrapped))

        assertEquals(BioAuthFailure.PermanentlyInvalidated, outcome.reason)
    }

    /**
     * Unknown state must not be read as changed state. If the platform will not say what the
     * biometric set is, retiring the enrolment on that basis would destroy a working one.
     */
    @Test
    fun `an unreadable biometric state does not retire anything`() = runBlocking {
        val enrolled = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))
        api.stateHash = null

        assertIs<BioAuthService.UnlockOutcome.Unlocked>(service.unlock(alias, enrolled.wrapped))
        assertTrue(api.hasKey(alias))
    }

    // --- failure mapping ------------------------------------------------------------------------

    @Test
    fun `each native failure maps to the case whose remedy is different`() = runBlocking {
        val enrolled = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))

        val cases = listOf(
            Triple(LA_DOMAIN, -2L, BioAuthFailure.Cancelled),        // userCancel
            Triple(LA_DOMAIN, -4L, BioAuthFailure.Cancelled),        // systemCancel
            Triple(LA_DOMAIN, -9L, BioAuthFailure.Cancelled),        // appCancel
            Triple(OS_STATUS_DOMAIN, -128L, BioAuthFailure.Cancelled), // errSecUserCanceled
            Triple(LA_DOMAIN, -1L, BioAuthFailure.Failed),           // authenticationFailed
            Triple(LA_DOMAIN, -8L, BioAuthFailure.Lockout),          // biometryLockout
            Triple(LA_DOMAIN, -6L, BioAuthFailure.Unavailable),      // biometryNotAvailable
            Triple(OS_STATUS_DOMAIN, -34018L, BioAuthFailure.Unavailable), // missing entitlement
            Triple("com.example.unknown", 42L, BioAuthFailure.Failed), // never crash on a new code
        )

        for ((domain, code, expected) in cases) {
            api.unsealFailure = NativeOutcome.Failure(domain, code, null)
            val outcome = assertIs<BioAuthService.UnlockOutcome.Failed>(service.unlock(alias, enrolled.wrapped))
            assertEquals(expected, outcome.reason, "$domain $code")
        }
    }

    /** The prompt has to say what it is for; an unexplained system sheet is how users learn to click through. */
    @Test
    fun `the prompt carries a reason`() = runBlocking {
        val enrolled = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))
        api.unsealReasons.clear()

        service.unlock(alias, enrolled.wrapped)

        assertTrue(api.unsealReasons.single().isNotBlank())
    }

    // --- discard --------------------------------------------------------------------------------

    @Test
    fun `discard reports whether the key is really gone`() = runBlocking {
        assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))

        assertTrue(service.discard(alias))
        assertFalse(api.hasKey(alias))

        api.deleteSucceeds = false
        assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))
        assertFalse(service.discard(alias), "a keystore that refused must not read as success")
    }

    @Test
    fun `discard forgets the recorded biometric state too`() = runBlocking {
        assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))

        service.discard(alias)

        assertEquals(null, state.read(alias), "state for a key that no longer exists is litter")
    }

    // --- one machine, two builds ----------------------------------------------------------------

    /**
     * A debug build must not reach the key behind a release enrolment for the same account.
     *
     * Everything else per-variant is already separate — data directory, preferences node,
     * credential-store master key — but the keychain access group comes from the entitlement, and
     * both variants ship one of those. So the Enclave tag is the last thing that could collide, and
     * it would: it is built from the account name, and the same name exists in both vaults.
     * Enrolling in a debug build would replace the release build's key, and the next real unlock
     * would report an enrolment retired by a build the user was only testing with.
     *
     * One fake Enclave serves both services here. Two would make the collision impossible and the
     * test meaningless.
     */
    @Test
    fun `a debug build's enrolment leaves a release build's key alone`() = runBlocking {
        val shared = FakeMacSecurityApi()
        val release = MacosBioAuthService(shared, InMemoryBiometryState())
        val debug = MacosBioAuthService(shared, InMemoryBiometryState(), keyNamespace = "debug.")
        val made = assertIs<BioAuthService.EnrollOutcome.Enrolled>(release.enroll(alias, secret.copyOf()))

        assertIs<BioAuthService.EnrollOutcome.Enrolled>(debug.enroll(alias, secret.copyOf()))

        assertIs<BioAuthService.UnlockOutcome.Unlocked>(release.unlock(alias, made.wrapped))
        assertTrue(shared.hasKey(alias), "the release key must survive a debug enrolment")
        assertTrue(shared.hasKey("debug.$alias"), "and the debug build must have its own")
    }

    /** And retiring one must not retire the other. */
    @Test
    fun `discarding in one build leaves the other build's key alone`() = runBlocking {
        val shared = FakeMacSecurityApi()
        val release = MacosBioAuthService(shared, InMemoryBiometryState())
        val debug = MacosBioAuthService(shared, InMemoryBiometryState(), keyNamespace = "debug.")
        assertIs<BioAuthService.EnrollOutcome.Enrolled>(release.enroll(alias, secret.copyOf()))
        assertIs<BioAuthService.EnrollOutcome.Enrolled>(debug.enroll(alias, secret.copyOf()))

        assertTrue(debug.discard(alias))

        assertTrue(shared.hasKey(alias), "discarding a debug enrolment must not touch the release one")
        assertFalse(shared.hasKey("debug.$alias"))
    }
}

/** The state snapshot, in memory. Production keeps it in the desktop preferences. */
internal class InMemoryBiometryState : BiometryStateStore {
    private val values = mutableMapOf<String, ByteArray>()
    override fun read(alias: String): ByteArray? = values[alias]
    override fun write(alias: String, hash: ByteArray) { values[alias] = hash }
    override fun remove(alias: String) { values.remove(alias) }
}

/** A state store whose write refuses, the way a wedged preferences file would. */
internal class RefusingStateStore : BiometryStateStore {
    override fun read(alias: String): ByteArray? = null
    override fun write(alias: String, hash: ByteArray) = error("preferences unavailable")
    override fun remove(alias: String) = Unit
}
