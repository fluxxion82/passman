package ai.passman.platform.recovery

import ai.passman.cache.di.passmanSessionScope
import ai.passman.crypto.vault.VaultSession
import ai.passman.crypto.vault.VaultSessionKey
import ai.passman.domain.base.CoroutinesContextFacade
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.PortableVaultUpgradeProposal
import ai.passman.domain.settings.repository.PortableVaultRepository
import ai.passman.domain.settings.exception.PortableVaultFailure
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.vault.MissingRecoveryRecord
import ai.passman.platform.vault.NewerRecoveryRecordRequired
import ai.passman.platform.vault.PortableVaultFormat
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import kotlinx.coroutines.withContext
import org.koin.core.qualifier.named

class JvmPortableVaultRepository(
    private val userPreferences: UserPreferences,
    private val recovery: JvmPortableVaultRecovery,
    format: PortableVaultFormat,
    storage: PasswordDatabaseStorage,
    private val coroutinesContextFacade: CoroutinesContextFacade,
) : PortableVaultRepository {
    private val upgrade = RecoveryUpgrade(recovery, format, storage)

    override suspend fun getAccess(): Outcome<PortableVaultAccess> =
        withSession("Could not read recovery details") { username, key -> recovery.access(username, key) }

    override suspend fun proposeUpgrade(): Outcome<PortableVaultUpgradeProposal> =
        withSession("Could not prepare the recovery phrase") { username, key -> upgrade.propose(username, key) }

    override suspend fun commitUpgrade(proposal: PortableVaultUpgradeProposal): Outcome<Unit> =
        withSession("Could not finish the upgrade") { username, key ->
            require(proposal is RecoveryUpgrade.Proposal)
            upgrade.commit(username, key, proposal)
        }

    private suspend fun <T : Any> withSession(
        fallback: String,
        action: (String, VaultSessionKey) -> T,
    ): Outcome<T> = catchingCancellable {
        passmanSessionScope(userPreferences.getSessionId()) { scope ->
            val user = userPreferences.getUser() as? AppUser.LoggedIn
                ?: return@passmanSessionScope Outcome.Error("Sign in first", PortableVaultFailure())
            val key = scope.get<VaultSession>(named(VAULT_SESSION_HANDLE)).require()
            withContext(coroutinesContextFacade.io) { Outcome.Success(action(user.userName, key)) }
        }
    }.getOrElse { failure(it, fallback) }

    private fun failure(error: Throwable, fallback: String): Outcome.Error {
        val message = when (error) {
            is MissingRecoveryRecord, is NewerRecoveryRecordRequired -> error.message ?: fallback
            else -> fallback
        }
        return Outcome.Error(message, PortableVaultFailure())
    }
}
