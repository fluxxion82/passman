package ai.passman.domain.crypto.repository

/** The process-lifetime key caches a logout has to drop. */
interface SessionKeyCache {
    suspend fun clear()
}
