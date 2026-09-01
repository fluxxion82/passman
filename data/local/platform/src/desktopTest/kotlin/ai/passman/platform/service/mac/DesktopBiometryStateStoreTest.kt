package ai.passman.platform.service.mac

import ai.passman.platform.prefs.EncryptionSettingsFactory
import com.russhwolf.settings.MapSettings
import com.russhwolf.settings.Settings
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DesktopBiometryStateStoreTest {

    private val settings = MapSettings()
    private val store = DesktopBiometryStateStore(
        object : EncryptionSettingsFactory {
            override fun createEncrypted(name: String): Settings = settings
        },
    )

    @Test
    fun `a written state reads back byte for byte`() {
        val hash = ByteArray(32) { it.toByte() }

        store.write("passman.biometric-unlock.alice", hash)

        assertContentEquals(hash, store.read("passman.biometric-unlock.alice"))
    }

    @Test
    fun `an alias with no state reads null rather than throwing`() {
        assertNull(store.read("passman.biometric-unlock.nobody"))
    }

    /** One machine, several accounts: clearing one must not touch another. */
    @Test
    fun `state is per alias`() {
        store.write("passman.biometric-unlock.alice", byteArrayOf(1))
        store.write("passman.biometric-unlock.bob", byteArrayOf(2))

        store.remove("passman.biometric-unlock.alice")

        assertNull(store.read("passman.biometric-unlock.alice"))
        assertContentEquals(byteArrayOf(2), store.read("passman.biometric-unlock.bob"))
    }

    /**
     * A damaged value must read as "unknown", not blow up a login screen — and unknown is the safe
     * answer, because the service refuses to retire an enrolment on a state it cannot read.
     */
    @Test
    fun `an undecodable value reads as unknown`() {
        store.write("passman.biometric-unlock.alice", byteArrayOf(1, 2, 3))
        val key = settings.keys.single { it.contains("alice") }
        settings.putString(key, "not base64 @@@@")

        assertNull(store.read("passman.biometric-unlock.alice"))
    }

    /** The snapshot is bookkeeping, but it should not be sitting next to the sealed password. */
    @Test
    fun `state lives under its own namespaced key`() {
        store.write("passman.biometric-unlock.alice", byteArrayOf(7))

        assertTrue(settings.keys.single().startsWith("state."))
    }
}
