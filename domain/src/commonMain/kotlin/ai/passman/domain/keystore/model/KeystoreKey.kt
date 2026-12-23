package ai.passman.domain.keystore.model

import ai.passman.domain.base.REDACTED
import ai.passman.domain.crypto.model.CryptAction
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient

@Serializable
data class KeystoreKey(
    val keyAlias: String,
    val keyPassword: String,
    val keyAlgorithm: KeystoreKeyAlgorithm,
    // Computed from the open store and never stored.
    @Transient val supportedActions: Set<CryptAction> = emptySet(),
) {
    override fun toString() =
        "KeystoreKey(keyAlias=$keyAlias, keyPassword=$REDACTED, keyAlgorithm=$keyAlgorithm)"
}
