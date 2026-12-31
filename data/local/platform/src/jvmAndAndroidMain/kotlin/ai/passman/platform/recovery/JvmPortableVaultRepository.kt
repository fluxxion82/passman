package ai.passman.platform.recovery

import ai.passman.cache.di.passmanSessionScope
import ai.passman.crypto.vault.VaultSession
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.repository.PortableVaultRepository
import ai.passman.domain.settings.exception.PortableVaultFailure
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.vault.NewerRecoveryRecordRequired
import ai.passman.platform.vault.PortableVaultFormat
import ai.passman.repo.di.VAULT_SESSION_HANDLE
import org.koin.core.qualifier.named

class JvmPortableVaultRepository(
    private val userPreferences: UserPreferences,
    private val recovery: JvmPortableVaultRecovery,
    format: PortableVaultFormat,
    storage: PasswordDatabaseStorage,
) : PortableVaultRepository {
    private val upgrade = RecoveryUpgrade(recovery, format, storage)

    override suspend fun getAccess(): Outcome<PortableVaultAccess> = catchingCancellable {
        passmanSessionScope(userPreferences.getSessionId()) { scope ->
            val user = userPreferences.getUser() as? AppUser.LoggedIn
                ?: return@passmanSessionScope Outcome.Error("sign in before viewing portable vault access", PortableVaultFailure())
            val sessionKey = scope.get<VaultSession>(named(VAULT_SESSION_HANDLE)).require()
            Outcome.Success(recovery.access(user.userName, sessionKey))
        } ?: Outcome.Error("no active password session", PortableVaultFailure())
    }.getOrElse { failure(it, "portable vault access failed") }

    override suspend fun upgradeToBip39Phrase(): Outcome<PortableVaultAccess> = catchingCancellable {
        passmanSessionScope(userPreferences.getSessionId()) { scope ->
            val user = userPreferences.getUser() as? AppUser.LoggedIn
                ?: return@passmanSessionScope Outcome.Error("sign in before upgrading portable vault access", PortableVaultFailure())
            val sessionKey = scope.get<VaultSession>(named(VAULT_SESSION_HANDLE)).require()
            Outcome.Success(upgrade.upgrade(user.userName, sessionKey))
        } ?: Outcome.Error("no active password session", PortableVaultFailure())
    }.getOrElse { failure(it, "portable vault recovery upgrade failed") }

    private fun failure(error: Throwable, fallback: String): Outcome.Error {
        val message = when (error) {
            is MissingRecoveryRecord, is NewerRecoveryRecordRequired -> error.message ?: fallback
            else -> fallback
        }
        return Outcome.Error(message, PortableVaultFailure())
    }
}
