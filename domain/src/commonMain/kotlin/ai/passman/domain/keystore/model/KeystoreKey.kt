package ai.passman.domain.keystore.model

import ai.passman.domain.base.REDACTED
import kotlinx.serialization.Serializable

@Serializable
data class KeystoreKey(
    val keyAlias: String,
    val keyPassword: String,
    val keyAlgorithm: KeystoreKeyAlgorithm,
) {
    override fun toString() =
        "KeystoreKey(keyAlias=$keyAlias, keyPassword=$REDACTED, keyAlgorithm=$keyAlgorithm)"
}
