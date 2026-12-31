package ai.passman.pgp

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.exception.Failure
import ai.passman.domain.pgp.exception.PgpFailure
import java.security.NoSuchAlgorithmException
import java.security.ProviderException
import org.bouncycastle.openpgp.PGPException

/**
 * Raised by [unlocking] alone. Carries [UNLOCK_FAILED_MESSAGE] rather than the cause's text, so a
 * damaged ring, or one declaring an algorithm OpenPGP does not define, reads the same as a mistyped
 * passphrase instead of naming the corruption site. BouncyCastle's own wording stays on the cause.
 */
class WrongPassphraseException(cause: PGPException) : PGPException(UNLOCK_FAILED_MESSAGE, cause)

internal inline fun <T> unlocking(block: () -> T): T =
    try {
        block()
    } catch (e: WrongPassphraseException) {
        throw e
    } catch (e: PGPException) {
        if (e.missingAlgorithmSupport()) throw e
        throw WrongPassphraseException(e)
    }

internal fun Throwable.missingAlgorithmSupport(): Boolean =
    causes().any { it is NoSuchAlgorithmException || it is ProviderException }

const val UNLOCK_FAILED_MESSAGE = PgpFailure.WrongPassword.MESSAGE

fun Throwable.toPgpOutcome(message: String, fallback: Failure): Outcome.Error {
    if (causes().any { it is WrongPassphraseException }) {
        return Outcome.Error(UNLOCK_FAILED_MESSAGE, PgpFailure.WrongPassword)
    }
    val problem = causes().filterIsInstance<PgpMessageException>().firstOrNull()
        ?: return Outcome.Error(message, fallback)
    val failure = when (problem) {
        is EncryptionKeyUnavailableException, is UnreadableRecipientSecretException -> PgpFailure.EncryptFailure
        is SigningKeyUnavailableException -> PgpFailure.SignFailure
        is UnsupportedRecipientKeyException -> PgpFailure.UnsupportedKeyAlgorithm(problem.algorithmId)
        is UnsupportedSigningKeyException -> PgpFailure.UnsupportedKeyAlgorithm(problem.algorithmId)
        is SignerKeyNotFoundException -> PgpFailure.SignerKeyNotFound(problem.keyId)
        is NotSignedBySelectedKeyException -> PgpFailure.SignerKeyNotFound(problem.keyId)
        is SignerKeyInvalidException -> PgpFailure.SignerKeyInvalid
        is SignatureMismatchException -> PgpFailure.SignatureMismatch
        is MessageNotSignedException -> PgpFailure.MessageNotSigned
        is NotEncryptedToKeyException -> PgpFailure.NotEncryptedToKey
        is SelectedKeyUnavailableException, is UnprotectedMessageException, is UnsupportedMessageException -> fallback
    }
    return Outcome.Error(problem.userMessage, failure)
}

private fun Throwable.causes(): Sequence<Throwable> =
    generateSequence(this) { t -> t.cause?.takeIf { it !== t } }.take(CAUSE_DEPTH)

private const val CAUSE_DEPTH = 8
