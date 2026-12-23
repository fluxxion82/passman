package ai.passman.viewmodel.passphrase

import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

internal class QrImageRequest {
    private var currentId: String? = null

    @OptIn(ExperimentalUuidApi::class)
    fun begin(): String = Uuid.random().toString().also { currentId = it }

    fun isCurrent(requestId: String): Boolean = currentId == requestId

    fun finish(requestId: String): Boolean {
        if (!isCurrent(requestId)) return false
        invalidate()
        return true
    }

    fun invalidate() {
        currentId = null
    }
}
