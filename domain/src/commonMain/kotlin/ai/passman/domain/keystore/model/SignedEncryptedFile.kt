package ai.passman.domain.keystore.model

import ai.passman.domain.crypto.model.EncryptedData

data class SignedEncryptedFile(val encryptedData: EncryptedData, val signature: String) {
    override fun toString() = "SignedEncryptedFile"
}
