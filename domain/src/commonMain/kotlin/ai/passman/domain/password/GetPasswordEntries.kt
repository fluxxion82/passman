package ai.passman.domain.password

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.reloading
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.password.persistence.PasswordEventPersistence
import ai.passman.domain.password.repository.PasswordRepository
import kotlinx.coroutines.flow.Flow

class GetPasswordEntries(
    private val passwordRepository: PasswordRepository,
    private val passwordEventPersistence: PasswordEventPersistence,
) : Usecase<Unit, Flow<List<PasswordEntry>>> {

    override suspend fun invoke(param: Unit): Flow<List<PasswordEntry>> = observe(null)

    fun observe(onReadError: ((String) -> Unit)?): Flow<List<PasswordEntry>> =
        passwordEventPersistence.events().reloading {
            passwordRepository.getPasswordEntries(onReadError).sortedBy { it.entryName.lowercase() }
        }
}
