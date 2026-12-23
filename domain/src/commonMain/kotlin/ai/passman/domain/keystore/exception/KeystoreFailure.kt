package ai.passman.domain.keystore.exception

import ai.passman.domain.exception.Failure

sealed class KeystoreFailure {
    data object NoSession : Failure.FeatureFailure()
    data object NotFound : Failure.FeatureFailure()
    data object KeyNotFound : Failure.FeatureFailure()
    data object GetAliasesFailure : Failure.FeatureFailure()
    data object CreateKeystore : Failure.FeatureFailure()
    data object AliasAlreadyExists : Failure.FeatureFailure()
    data object KeyGenerationFailure : Failure.FeatureFailure()
    data object ChangePasswordFailure : Failure.FeatureFailure()
    data object EncryptFailure : Failure.FeatureFailure()
    data object DecryptFailure : Failure.FeatureFailure()
    data object UnsupportedKeyOperation : Failure.FeatureFailure()
    data object MalformedSignature : Failure.FeatureFailure()
    data object SignatureNotValid : Failure.FeatureFailure()
    data object FileUnavailable : Failure.FeatureFailure()
    data object SignFailure : Failure.FeatureFailure()
    data object VerifyFailure : Failure.FeatureFailure()
}
