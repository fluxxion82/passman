package ai.passman.viewmodel.pgp.userid.add

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.UpdateUserId
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.pgp.model.UserIdAction
import ai.passman.viewmodel.pgp.keys.PgpKeyEditViewModel
import kotlinx.coroutines.flow.MutableStateFlow

class AddUserIdViewModel(
    keyId: Long,
    getPgpKey: GetPgpKey,
    private val updateUserId: UpdateUserId,
) : PgpKeyEditViewModel(keyId, getPgpKey) {
    val nameState = MutableStateFlow("")
    val emailState = MutableStateFlow("")

    fun onNameChange(name: String) {
        nameState.value = name
        setError("")
    }

    fun onEmailChange(email: String) {
        emailState.value = email
        setError("")
    }

    fun onCreateClick() {
        submit("Could not add this user ID") { key ->
            if (key.publicKey.userIds.any { it.email == emailState.value }) {
                return@submit Outcome.Error("A user ID with this email already exists", PgpFailure.AddUserIdFailure)
            }
            updateUserId(
                UpdateUserId.UpdateUserIdRequest(
                    keyPair = key,
                    password = passwordState.value,
                    userId = UserId(
                        name = nameState.value,
                        email = emailState.value,
                        isRevoked = false,
                    ),
                    userIdAction = UserIdAction.ADD,
                )
            )
        }
    }
}
