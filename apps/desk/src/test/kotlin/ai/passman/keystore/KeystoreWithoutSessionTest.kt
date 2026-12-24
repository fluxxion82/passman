package ai.passman.keystore

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.repository.KeystoreRepository
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.UserEvent
import ai.passman.viewmodel.keystore.details.KeystoreDetailsViewModel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

class KeystoreWithoutSessionTest : KeystoreDetailsTestFixture() {
    @Test
    fun restoredDetailsDoesNotShowGenericLoadErrorWithoutSession() = runBlocking {
        sessionScope.close()
        preferences.clear()

        val details = openDetails()
        withTimeout(60_000) {
            combine(details.isError, lockCount) { error, count -> error || count > 0 }.first { it }
        }
        assertFalse(details.isError.value, "Details showed the generic keystore load error for a missing session")
        assertEquals("", details.keyStorePassword.value)
        assertEquals(1, lockCount.value)

        startSession()
        userEvents.update(UserEvent.LoginChanged(preferences.getUser()))
        unlockDetails()
        assertEquals(1, lockCount.value)
    }

    @Test
    fun correctPasswordListsAliasWithLiveSession() = runBlocking {
        val details = openDetails()
        withTimeout(60_000) { details.keyAliasList.first { it.isNotEmpty() } }
        assertEquals(rsaAlias, details.keyAliasList.value.single().keyAlias)
        assertFalse(details.isError.value)
        assertEquals(0, lockCount.value)
    }

    @Test
    fun restoredToolsLockWhenKeyCannotLoad() = runBlocking {
        sessionScope.close()
        preferences.clear()

        val tools = openTools(rsaAlias)

        // The lock is emitted before the lookup finishes, but its collector is a separate coroutine
        // and can still be queued behind it.
        withTimeout(60_000) {
            combine(tools.isError, lockCount) { error, count -> error || count > 0 }.first { it }
        }
        assertEquals(1, lockCount.value, "locks; error shown: ${tools.errorMessage.value}")
        assertTrue(tools.availableActions.value.isEmpty(), "actions: ${tools.availableActions.value}")
        assertFalse(tools.isError.value, "error shown: ${tools.errorMessage.value}")
        assertNull(tools.errorMessage.value)
    }

    @Test
    fun toolsLockWhenSessionEndsAfterKeyLoaded() = runBlocking {
        val tools = openTools(unlockDetails())
        assertTrue(CryptAction.ENCRYPT in tools.availableActions.value)
        tools.onInputTextChanged("plain text")
        tools.onPasswordChanged(password)
        sessionScope.close()
        preferences.clear()
        repository.clearKeyStore()

        tools.onActionClick()
        withTimeout(60_000) { tools.isLoading.first { !it } }
        withTimeout(60_000) {
            combine(tools.isError, lockCount) { error, count -> error || count > 0 }.first { it }
        }

        assertEquals(1, lockCount.value, "locks; error shown: ${tools.errorMessage.value}")
        assertEquals("", tools.aliasPassword.value)
        assertEquals("", tools.outputData.value)
        assertFalse(tools.isError.value)
        assertNull(tools.errorMessage.value)
    }

    private suspend fun openDetails(): KeystoreDetailsViewModel {
        assertIs<AppUser.LoggedIn>(preferences.getUser())
        assertTrue(repository.getAllKeystores().any { it.path == store.path && it.name == store.name })

        val aliasesReturned = CompletableDeferred<Unit>()
        val observed = object : KeystoreRepository by repository {
            override suspend fun getAliases(
                path: String,
                keystoreName: String,
                password: String,
            ): Outcome<List<KeystoreKey>> {
                val result = repository.getAliases(path, keystoreName, password)
                aliasesReturned.complete(Unit)
                return result
            }
        }
        val details = enterDetailsPassword(observed)
        withTimeout(60_000) { aliasesReturned.await() }
        return details
    }
}
