package ai.passman.platform.service.mac

import ai.passman.platform.prefs.encryptedSettings
import ai.passman.platform.prefs.EncryptionSettingsFactory
import ai.passman.platform.service.BioAuthFailure
import ai.passman.platform.service.BioAuthService
import com.russhwolf.settings.Settings
import java.util.prefs.Preferences
import javax.crypto.KeyGenerator
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull

/**
 * The service against the real state store, rather than an in-memory stand-in for it.
 *
 * `MacosBioAuthServiceTest` uses a map-backed store, which is right for testing the service's
 * lifecycle decisions and blind to the thing that actually broke: the alias arrives here as
 * `passman.biometric-unlock.<username>`, the store prefixes it again, and the resulting preference
 * key is far past what `java.util.prefs` accepts. Enrolment wrote a biometric snapshot it could not
 * read back, so the next unlock found no recorded state, concluded the enrolment could no longer
 * report itself invalidated, and retired it — the user saw "biometric unlock was turned off because
 * this device's biometrics changed" immediately after turning it on, forever.
 *
 * A fake store cannot show that, so this one is real. Only the Enclave is faked.
 */
class MacosBioAuthServiceStateStoreTest {

    private val node: Preferences = Preferences.userRoot().node("ai.passman.test.biometrystate")
    /** One key for the life of the test, the way one machine has one master key. */
    private val masterKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val factory = object : EncryptionSettingsFactory {
        override fun createEncrypted(name: String): Settings =
            encryptedSettings(masterKey = masterKey, node = node)
    }
    private val api = FakeMacSecurityApi()
    private val service = MacosBioAuthService(api, DesktopBiometryStateStore(factory))

    /** A real account name. The bug needed only two characters, but the report came from this one. */
    private val alias = "passman.biometric-unlock.fluxxion@gmail.com"
    private val secret = "correct horse battery staple".encodeToByteArray()

    @AfterTest
    fun tearDown() {
        runCatching { node.removeNode() }
    }

    @Test
    fun `an enrolment survives to the next unlock`() = runBlocking {
        val enrolled = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))

        val unlocked = service.unlock(alias, enrolled.wrapped)

        assertIs<BioAuthService.UnlockOutcome.Unlocked>(unlocked)
        assertContentEquals(secret, unlocked.secret)
    }

    /** The snapshot has to be on disk, not merely accepted by a write that went nowhere. */
    @Test
    fun `enrolment records a biometric snapshot the store can read back`() = runBlocking {
        assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))

        val recorded = DesktopBiometryStateStore(factory).read(alias)

        assertNotNull(recorded, "a snapshot that cannot be read back is a snapshot that was not taken")
        assertContentEquals(api.stateHash, recorded)
    }

    /** Repeated unlocks must not erode the enrolment — the report was "every time, forever". */
    @Test
    fun `an enrolment survives repeated unlocks`() = runBlocking {
        val enrolled = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))

        repeat(3) { assertIs<BioAuthService.UnlockOutcome.Unlocked>(service.unlock(alias, enrolled.wrapped)) }
    }

    /** And the invalidation it was falsely reporting must still be reported when it is real. */
    @Test
    fun `a changed biometric set still retires the enrolment`() = runBlocking {
        val enrolled = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))

        api.stateHash = byteArrayOf(9, 9, 9)
        val unlocked = service.unlock(alias, enrolled.wrapped)

        assertIs<BioAuthService.UnlockOutcome.Failed>(unlocked)
        assertEquals(BioAuthFailure.PermanentlyInvalidated, unlocked.reason)
    }

    /** Two accounts on one machine must not read each other's snapshot. */
    @Test
    fun `each account keeps its own snapshot`() = runBlocking {
        val other = "passman.biometric-unlock.someone-else@example.com"
        val mine = assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(alias, secret.copyOf()))
        assertIs<BioAuthService.EnrollOutcome.Enrolled>(service.enroll(other, secret.copyOf()))

        assertIs<BioAuthService.UnlockOutcome.Unlocked>(service.unlock(alias, mine.wrapped))
        Unit
    }
}
