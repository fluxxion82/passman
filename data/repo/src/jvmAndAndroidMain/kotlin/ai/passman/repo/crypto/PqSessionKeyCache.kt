package ai.passman.repo.crypto

import ai.passman.domain.crypto.repository.SessionKeyCache

/** The two post-quantum key managers behind one contract, so domain can drop them at logout. */
class PqSessionKeyCache(
    private val hybridKeyManager: HybridKeyManager,
    private val mlDsaKeyManager: MlDsaKeyManager,
) : SessionKeyCache {

    override suspend fun clear() {
        hybridKeyManager.clearCache()
        mlDsaKeyManager.clearCache()
    }
}
