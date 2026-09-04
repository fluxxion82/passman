package ai.passman.domain.keystore

import ai.passman.domain.base.invoke
import ai.passman.domain.crypto.RecordingCryptoPreferences
import ai.passman.domain.crypto.RecordingSessionKeyCache
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

/** This use case had no call site at all, so nothing it does was ever exercised. */
class ClearCryptoKeysTest {

    @Test
    fun `every cache that outlives a session is dropped`() = runTest {
        val preferences = RecordingCryptoPreferences()
        val keystore = FakeKeystoreRepository()
        val keyCache = RecordingSessionKeyCache()

        ClearCryptoKeys(keystore, preferences, keyCache)()

        assertTrue(preferences.keysCleared, "the wrapped vault key stays on disk")
        assertEquals(1, keystore.keyStoreClears, "the unlocked keystore stays in memory")
        assertEquals(1, keyCache.clears, "the hybrid and ML-DSA private keys stay in memory")
    }

    /** The whole node goes, which is a superset of the two keys `clearEncryptedData` removes. */
    @Test
    fun `the prefs node is cleared rather than two keys removed from it`() = runTest {
        val preferences = RecordingCryptoPreferences()

        ClearCryptoKeys(FakeKeystoreRepository(), preferences, RecordingSessionKeyCache())()

        assertTrue(preferences.keysCleared)
        assertTrue(!preferences.encryptedDataCleared, "two overlapping clears read as one being wrong")
    }

    /** Disk first with no `finally` meant one `BackingStoreException` skipped both memory clears. */
    @Test
    fun `a failing prefs clear still empties both in-memory caches`() = runTest {
        val keystore = FakeKeystoreRepository()
        val keyCache = RecordingSessionKeyCache()
        val preferences = RecordingCryptoPreferences(IllegalStateException("backing store unavailable"))

        assertFailsWith<IllegalStateException> { ClearCryptoKeys(keystore, preferences, keyCache)() }

        assertEquals(1, keystore.keyStoreClears, "the unlocked keystore stayed in memory")
        assertEquals(1, keyCache.clears, "the post-quantum private keys stayed in memory")
    }
}
