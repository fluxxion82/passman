package ai.passman.domain.crypto

import ai.passman.domain.crypto.model.EncryptedData
import ai.passman.domain.crypto.repository.CryptoPreferences
import ai.passman.domain.crypto.repository.SessionKeyCache

/** Shared by every test that drives a logout, so "what teardown touched" is asserted one way. */
class RecordingCryptoPreferences(private val failure: Throwable? = null) : CryptoPreferences {
    var keysCleared = false
        private set
    var encryptedDataCleared = false
        private set

    override fun clearKeys() {
        keysCleared = true
        failure?.let { throw it }
    }

    override fun clearEncryptedData() {
        encryptedDataCleared = true
    }

    override fun getEncryptedKey(): String? = null
    override fun setEncryptedKey(key: String?) = Unit
    override suspend fun getEncryptedData(): EncryptedData? = null
    override suspend fun setEncryptedData(cipherData: EncryptedData) = Unit
}

class RecordingSessionKeyCache : SessionKeyCache {
    var clears = 0
        private set

    override suspend fun clear() {
        clears++
    }
}
