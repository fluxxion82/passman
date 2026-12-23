package ai.passman.domain.keystore.model

import ai.passman.domain.exception.Failure

/**
 * What a keystore lookup found. [Absent] and [Unavailable] are one null out of `File.listFiles`,
 * and only [Absent] means the keystore is gone — see `KeystoreRepository.loadKeystore`.
 */
sealed interface KeystoreLookup {
    data class Found(val keystore: KeyStoreInfo, val unlockFailure: Failure? = null) : KeystoreLookup
    data object Absent : KeystoreLookup
    data object Unavailable : KeystoreLookup
}
