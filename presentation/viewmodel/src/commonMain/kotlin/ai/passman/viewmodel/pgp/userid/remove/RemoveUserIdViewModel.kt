package ai.passman.viewmodel.pgp.userid.remove

import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.UpdateUserId
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.pgp.model.UserIdAction
import ai.passman.viewmodel.pgp.keys.PgpKeyEditViewModel

class RemoveUserIdViewModel(
    val keyId: Long,
    val userId: String,
    val userIdAction: UserIdAction,
    getPgpKey: GetPgpKey,
    private val updateUserId: UpdateUserId,
) : PgpKeyEditViewModel(keyId, getPgpKey) {
    fun onRemoveClick() {
        submit("Could not update this user ID") { key ->
            updateUserId(
                UpdateUserId.UpdateUserIdRequest(
                    keyPair = key,
                    password = passwordState.value,
                    userId = UserId.processUserId(userId, false),
                    userIdAction = userIdAction,
                )
            )
        }
    }
}
