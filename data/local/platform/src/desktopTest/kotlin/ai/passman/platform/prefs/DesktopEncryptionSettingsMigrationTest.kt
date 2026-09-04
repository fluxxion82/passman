package ai.passman.platform.prefs

import java.io.File
import java.security.Key
import java.util.prefs.Preferences
import javax.crypto.spec.SecretKeySpec
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Node emptiness used to be the "already migrated" flag, so every logout re-imported the flat node. */
class DesktopEncryptionSettingsMigrationTest {

    private val key: Key = SecretKeySpec(ByteArray(32) { it.toByte() }, "AES")
    private val legacy: Preferences = Preferences.userRoot().node("ai.passman.test.migration")
    private val lockDirectory = File(
        System.getProperty("java.io.tmpdir"),
        "passman-prefs-migration-${System.nanoTime()}",
    )

    @AfterTest
    fun tearDown() {
        runCatching { legacy.removeNode() }
        runCatching { File(lockDirectory.parentFile, "${lockDirectory.name}.lock").delete() }
    }

    private fun migrate() = migrateLegacyFlatNode(legacy, lockDirectory)

    /** The pre-split shape: one flat node holding every store's entries, written encrypted. */
    private fun seedLegacyFlatNode(vararg entries: Pair<String, String>) {
        val flat = EncryptedPreferences(key, legacy)
        entries.forEach { (name, value) -> flat.put(name, value) }
    }

    private fun store(name: String) = encryptedSettings(key, legacy.node(name))

    @Test
    fun `a logout does not resurrect the cleared vault key`() {
        seedLegacyFlatNode("key" to "wrapped-vault-key")
        migrate()
        assertEquals("wrapped-vault-key", store("user_vault").getStringOrNull("key"))

        store("user_vault").clear()
        migrate()

        assertNull(store("user_vault").getStringOrNull("key"), "logout must be durable")
    }

    /** The one window the marker-preserving `clear()` is load bearing for. */
    @Test
    fun `a logout between the child marker and the parent marker is still durable`() {
        seedLegacyFlatNode("key" to "wrapped-vault-key")
        migrate()
        legacy.remove(MIGRATION_MARKER)

        store("user_vault").clear()
        migrate()

        assertNull(store("user_vault").getStringOrNull("key"), "the vault node was re-seeded")
    }

    /** The mid-copy window: one entry reached disk, the child marker did not. */
    @Test
    fun `a store interrupted mid copy is completed rather than skipped`() {
        val devices = buildString { while (length < 20_000) append("device-").append(length).append(';') }
        seedLegacyFlatNode("key" to "wrapped-vault-key", "devices" to devices)
        val copied = legacy.keys().sorted().first()
        legacy.node("user_vault").apply {
            put(copied, legacy.get(copied, ""))
            flush()
        }

        migrate()

        assertEquals("wrapped-vault-key", store("user_vault").getStringOrNull("key"))
        assertEquals(devices, store("user_vault").getStringOrNull("devices"))
    }

    @Test
    fun `every allowlisted store is migrated in the pass that stamps the marker`() {
        seedLegacyFlatNode("key" to "wrapped-vault-key", "theme_mode" to "dark")

        migrate()

        LEGACY_FLAT_STORES.forEach { name ->
            assertEquals("dark", store(name).getStringOrNull("theme_mode"), "$name was stranded")
        }
    }

    /** The lazy-open trap: a store already populated must not stop the empty ones migrating. */
    @Test
    fun `a partially migrated install still migrates the stores that are empty`() {
        seedLegacyFlatNode("key" to "wrapped-vault-key", "theme_mode" to "dark")
        store("theme_prefs").putString("theme_mode", "light")

        migrate()

        assertEquals("wrapped-vault-key", store("user_vault").getStringOrNull("key"))
        assertEquals("light", store("theme_prefs").getStringOrNull("theme_mode"), "the store's own value lost")
    }

    @Test
    fun `clear keeps the marker while removing a digested key`() {
        val longKey = "state.passman.trusted-devices.fluxxion@gmail.com"
        assertTrue(longKey.length > 32, "this test is pointless unless the key is digested")
        seedLegacyFlatNode("key" to "wrapped-vault-key")
        migrate()
        store("trusted_devices").putString(longKey, "sealed-state")

        store("trusted_devices").clear()

        assertNull(store("trusted_devices").getStringOrNull(longKey))
        assertEquals("1", legacy.node("trusted_devices").get(MIGRATION_MARKER, null))
    }

    /** It is off the allowlist, so nothing seeds it — and its own entries outlive the vault's. */
    @Test
    fun `biometric unlock survives a vault logout`() {
        seedLegacyFlatNode("key" to "wrapped-vault-key")
        migrate()
        store("biometric_unlock").putString("state", "enrolled")

        store("user_vault").clear()

        assertEquals("enrolled", store("biometric_unlock").getStringOrNull("state"))
        assertNull(store("biometric_unlock").getStringOrNull("key"), "the vault key was seeded here")
    }

    @Test
    fun `a store added after the split is never seeded from the legacy node`() {
        seedLegacyFlatNode("key" to "wrapped-vault-key")

        migrate()

        listOf("sync_log_alice", "trusted_devices_alice", "biometric_unlock", "biometry_state")
            .forEach { assertTrue(legacy.node(it).keys().isEmpty(), "$it was seeded") }
    }

    /** A chunked value is `chunks:<n>` plus `<key>#0..#n-1`; migrating only some of them loses it. */
    @Test
    fun `a chunked value is reassembled after the migration`() {
        val big = buildString { while (length < 20_000) append("segment-").append(length).append(';') }
        seedLegacyFlatNode("devices" to big)

        migrate()

        assertEquals(big, store("trusted_devices").getStringOrNull("devices"))
    }

    @Test
    fun `a second pass copies nothing once the marker is stamped`() {
        seedLegacyFlatNode("key" to "wrapped-vault-key")
        migrate()
        seedLegacyFlatNode("cipher" to "added-after-the-marker")

        migrate()

        assertNull(store("user_vault").getStringOrNull("cipher"))
    }

    @Test
    fun `a fresh install stamps the marker without creating store nodes`() {
        migrate()

        assertEquals("1", legacy.get(MIGRATION_MARKER, null))
        assertTrue(legacy.childrenNames().isEmpty())
    }
}
