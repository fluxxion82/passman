package ai.passman.keystore

import ai.passman.domain.base.DefaultScopeFacade
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.ClearCryptoKeys
import ai.passman.domain.keystore.exception.KeystoreFailure
import ai.passman.domain.keystore.model.KeystoreEvent
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.repository.KeystoreRepository
import ai.passman.domain.user.GetAppUser
import ai.passman.domain.user.LogoutUser
import ai.passman.domain.user.lock.IdleSessionLock
import ai.passman.domain.user.lock.InMemorySessionLockPersistence
import ai.passman.domain.user.lock.UserActivityClock
import ai.passman.domain.user.persistences.InMemoryUserEventsPersistence
import ai.passman.domain.user.repository.UserRepository
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.time.Duration
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

class KeystoreDetailsAfterLogoutTest : KeystoreDetailsTestFixture() {
    private val userEvents = InMemoryUserEventsPersistence(contexts)

    @Test
    fun updateAfterLogoutDoesNotReopenKeystore() = runBlocking {
        assertUpdateLeavesStoreLocked { logoutUser -> logoutUser(true) }
    }

    @Test
    fun updateAfterIdleLockDoesNotReopenKeystore() = runBlocking {
        assertUpdateLeavesStoreLocked { logoutUser ->
            val scopes = DefaultScopeFacade(contexts)
            val locks = InMemorySessionLockPersistence()
            try {
                IdleSessionLock(
                    getAppUser = GetAppUser(preferences, userEvents),
                    logoutUser = logoutUser,
                    activityClock = UserActivityClock(),
                    sessionLockPersistence = locks,
                    scopeFacade = scopes,
                    timeout = Duration.ZERO,
                ).initialize()
                withTimeout(60_000) { locks.events().first() }
            } finally {
                scopes.transferScope.cancel()
                scopes.job.cancelAndJoin()
            }
        }
    }

    private suspend fun assertUpdateLeavesStoreLocked(endSession: suspend (LogoutUser) -> Unit) {
        val refreshed = CompletableDeferred<Unit>()
        val observed = object : KeystoreRepository by repository {
            private var calls = 0

            override suspend fun getAliases(
                path: String,
                keystoreName: String,
                password: String,
            ): Outcome<List<KeystoreKey>> {
                val result = repository.getAliases(path, keystoreName, password)
                if (++calls == 2) refreshed.complete(Unit)
                return result
            }
        }
        unlockDetails(observed)
        assertNotNull(repository.getKeystoreKey(store.path, store.name, rsaAlias))

        val users = mockk<UserRepository> {
            coEvery { logout() } answers { sessionScope.close() }
        }
        val clearKeys = ClearCryptoKeys(repository, mockk(relaxed = true), mockk(relaxed = true))
        endSession(LogoutUser(preferences, clearKeys, users, userEvents))
        assertNull(repository.getKeystoreKey(store.path, store.name, rsaAlias))

        // The alias list can stay identical after a refresh, so wait for the repository call itself.
        events.update(KeystoreEvent.Updated)
        withTimeout(60_000) { refreshed.await() }

        val signature = repository.signText(store.path, store.name, rsaAlias, "plain text", password)
        assertEquals(KeystoreFailure.NotFound, assertIs<Outcome.Error>(signature).cause)
        assertNull(repository.getKeystoreKey(store.path, store.name, rsaAlias))
    }
}
