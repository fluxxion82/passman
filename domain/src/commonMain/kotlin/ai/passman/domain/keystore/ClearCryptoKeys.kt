package ai.passman.domain.keystore

import ai.passman.domain.base.Usecase
import ai.passman.domain.crypto.repository.CryptoPreferences
import ai.passman.domain.crypto.repository.SessionKeyCache
import ai.passman.domain.keystore.repository.KeystoreRepository

/** The one teardown owner for key material: `LogoutUser` holds no second clear of its own. */
class ClearCryptoKeys(
    private val keystoreRepository: KeystoreRepository,
    private val cryptoPreferences: CryptoPreferences,
    private val sessionKeyCache: SessionKeyCache,
) : Usecase<Unit, Unit> {

    override suspend fun invoke(param: Unit) {
        // Memory first, and every step runs: a failed disk clear must not keep the keys handed out.
        val outcomes = listOf(
            runCatching { keystoreRepository.clearKeyStore() },
            runCatching { sessionKeyCache.clear() },
            runCatching { cryptoPreferences.clearKeys() },
        )
        outcomes.firstNotNullOfOrNull { it.exceptionOrNull() }?.let { throw it }
    }
}
