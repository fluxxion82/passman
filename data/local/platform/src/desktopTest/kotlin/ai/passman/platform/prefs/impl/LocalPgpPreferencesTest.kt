package ai.passman.platform.prefs.impl

import ai.passman.platform.prefs.EncryptionSettingsFactory
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.repo.datamapper.toAlgorithm
import com.russhwolf.settings.MapSettings
import com.russhwolf.settings.Settings
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking

class LocalPgpPreferencesTest {

    @Test
    fun `entries stored before the package rename still decode`() = runBlocking {
        val settings = MapSettings().apply {
            putString(
                "pgp_keys",
                """[{"fileName":"alice.asc","path":"/keys/alice.asc",""" +
                    """"type":{"type":"ai.sterling.passman.domain.pgp.model.PgpKeyType.Secret"},""" +
                    """"keyId":42,"creationTime":1,"expirationTime":null,"isRevoked":false,""" +
                    """"algorithm":"RSA_GENERAL","bitStrength":4096,"userIds":[],""" +
                    """"fingerprint":"AB12","isMaster":true,"isSigningKey":true,""" +
                    """"isEncryptionKey":false}]""",
            )
        }

        val list = preferences(settings).getPgpKeyList()

        assertEquals(1, list.size)
        assertEquals(PgpKeyType.Secret, list.single().type)
        assertEquals("alice.asc", list.single().fileName)
    }

    @Test
    fun `writes use the pinned short discriminators`() = runBlocking {
        val settings = MapSettings()

        preferences(settings).addPgpKey(key(type = PgpKeyType.Public))

        val stored = settings.getStringOrNull("pgp_keys").orEmpty()
        assertTrue("\"public\"" in stored, "expected pinned discriminator in: $stored")
        assertFalse("ai.passman" in stored, "package name must not leak into stored JSON: $stored")
    }

    @Test
    fun `added keys round trip`() = runBlocking {
        val preferences = preferences(MapSettings())

        preferences.addPgpKey(key(type = PgpKeyType.Secret))

        assertEquals(listOf(PgpKeyType.Secret), preferences.getPgpKeyList().map { it.type })
    }

    @Test
    fun `current and older ECDH names in stored keys resolve to algorithm 18`() = runBlocking {
        for (name in listOf("ECDH", "ECDH (Curve25519)", "EC")) {
            val settings = MapSettings()
            preferences(settings).addPgpKey(key(PgpKeyType.Public).copy(algorithm = name, bitStrength = 256))

            val stored = preferences(settings).getPgpKeyList().single()
            assertEquals(18, stored.algorithm.toAlgorithm(), name)
        }
    }

    @Test
    fun `developer key imported flag defaults to false and is keyed per account`() = runBlocking {
        val preferences = preferences(MapSettings())

        assertFalse(preferences.isDeveloperKeyImported("alice"))

        preferences.setDeveloperKeyImported("alice")

        assertTrue(preferences.isDeveloperKeyImported("alice"))
        assertFalse(preferences.isDeveloperKeyImported("bob"), "the flag is per-account")
    }

    @Test
    fun `developer key imported flag does not disturb the stored key list`() = runBlocking {
        val settings = MapSettings()
        val preferences = preferences(settings)
        preferences.addPgpKey(key(type = PgpKeyType.Public))

        preferences.setDeveloperKeyImported("alice")

        assertEquals(listOf(PgpKeyType.Public), preferences.getPgpKeyList().map { it.type })
    }

    @Test
    fun `preferred signing key fingerprints round trip per account`() = runBlocking {
        val settings = MapSettings()
        val writer = preferences(settings)
        val alice = "ab".repeat(20)
        val bob = "cd".repeat(32)

        writer.setPreferredSigningKeyFingerprint("alice", alice)
        writer.setPreferredSigningKeyFingerprint("bob", bob)

        val reader = preferences(settings)
        assertEquals(alice.uppercase(), reader.getPreferredSigningKeyFingerprint("alice"))
        assertEquals(bob.uppercase(), reader.getPreferredSigningKeyFingerprint("bob"))
        val shorter = "ef".repeat(16)
        writer.setPreferredSigningKeyFingerprint("alice", shorter)
        assertEquals(shorter.uppercase(), reader.getPreferredSigningKeyFingerprint("alice"))
        assertEquals(bob.uppercase(), reader.getPreferredSigningKeyFingerprint("bob"))
    }

    @Test
    fun `legacy decimal signing key ids read as absent fingerprints`() = runBlocking {
        val settings = MapSettings()
        for (id in listOf(42L, Long.MIN_VALUE)) {
            settings.putString("preferred_signing_key_alice", id.toString())

            assertNull(preferences(settings).getPreferredSigningKeyFingerprint("alice"))
        }
    }

    @Test
    fun `malformed signing key fingerprints read as absent`() = runBlocking {
        val settings = MapSettings()
        for (invalid in listOf("", "ab".repeat(19), "g".repeat(40), "a".repeat(65))) {
            settings.putString("preferred_signing_key_alice", invalid)

            assertNull(preferences(settings).getPreferredSigningKeyFingerprint("alice"))
        }
    }

    @Test
    fun `preferred signing key round trips fingerprints and ignores legacy ids`() = runBlocking {
        val settings = MapSettings()
        val writer = preferences(settings)

        for (fingerprint in listOf("A".repeat(24) + "000000000000002A", "B".repeat(24) + "8000000000000000")) {
            writer.setPreferredSigningKeyFingerprint("alice", fingerprint)

            assertEquals(fingerprint, preferences(settings).getPreferredSigningKeyFingerprint("alice"))
        }
        for (legacy in listOf("42", Long.MIN_VALUE.toString())) {
            settings.putString("preferred_signing_key_alice", legacy)
            assertNull(preferences(settings).getPreferredSigningKeyFingerprint("alice"))
        }
    }

    @Test
    fun `preferred signing key is stored per account`() = runBlocking {
        val preferences = preferences(MapSettings())

        val fingerprint = "A".repeat(24) + "000000000000002A"
        preferences.setPreferredSigningKeyFingerprint("alice", fingerprint)

        assertEquals(fingerprint, preferences.getPreferredSigningKeyFingerprint("alice"))
        assertNull(preferences.getPreferredSigningKeyFingerprint("bob"))
    }

    @Test
    fun `a nonnumeric preferred signing key reads as absent and can be replaced`() = runBlocking {
        val settings = MapSettings().apply {
            putString("preferred_signing_key_alice", "invalid")
        }
        val preferences = preferences(settings)

        assertNull(preferences.getPreferredSigningKeyFingerprint("alice"))
        val fingerprint = "A".repeat(24) + "000000000000002A"
        preferences.setPreferredSigningKeyFingerprint("alice", fingerprint)
        assertEquals(fingerprint, preferences.getPreferredSigningKeyFingerprint("alice"))
    }

    @Test
    fun `a failed preference read returns null and a later write round trips`() = runBlocking {
        val stored = MapSettings()
        var failRead = true
        val settings = object : Settings by stored {
            override fun getStringOrNull(key: String): String? {
                if (failRead) error("Test settings read failed")
                return stored.getStringOrNull(key)
            }
        }
        val preferences = preferences(settings)

        assertNull(preferences.getPreferredSigningKeyFingerprint("alice"))
        failRead = false
        val fingerprint = "A".repeat(24) + "000000000000002A"
        preferences.setPreferredSigningKeyFingerprint("alice", fingerprint)
        assertEquals(fingerprint, preferences.getPreferredSigningKeyFingerprint("alice"))
    }

    @Test
    fun `remembering a signer preserves the key list and developer key flag`() = runBlocking {
        val preferences = preferences(MapSettings())
        val entry = key(type = PgpKeyType.Public)
        preferences.addPgpKey(entry)
        preferences.setDeveloperKeyImported("alice")

        val fingerprint = "A".repeat(24) + "000000000000002A"
        preferences.setPreferredSigningKeyFingerprint("alice", fingerprint)

        assertEquals(listOf(entry), preferences.getPgpKeyList())
        assertTrue(preferences.isDeveloperKeyImported("alice"))
        assertEquals(fingerprint, preferences.getPreferredSigningKeyFingerprint("alice"))
    }

    private fun key(type: PgpKeyType) = PgpKey(
        fileName = "bob.asc",
        path = "/keys/bob.asc",
        type = type,
        keyId = 7,
        creationTime = 2,
        expirationTime = null,
        isRevoked = false,
        algorithm = "RSA_GENERAL",
        bitStrength = 4096,
        userIds = emptyList(),
        fingerprint = "CD34",
        isMaster = false,
        isSigningKey = false,
        isEncryptionKey = true,
    )

    private fun preferences(settings: Settings) = LocalPgpPreferences(
        encryptedFactory = object : EncryptionSettingsFactory {
            override fun createEncrypted(name: String) = settings
        },
    )
}
