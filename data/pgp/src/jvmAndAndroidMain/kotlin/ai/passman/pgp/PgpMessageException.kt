package ai.passman.pgp

import org.bouncycastle.openpgp.PGPException

/** Only app-authored text can cross the boundary into a decrypt error shown on screen. */
sealed class PgpMessageException(val userMessage: String) : PGPException(userMessage)

class SelectedKeyUnavailableException : PgpMessageException(
    "The selected key is missing or ambiguous. Reopen the key and try again.",
)

class EncryptionKeyUnavailableException : PgpMessageException(
    "No valid encryption key is available. Check the selected key’s expiration and revocation status.",
)

class UnreadableRecipientSecretException(fileName: String) : PgpMessageException(
    "Could not read $fileName. It may hold the secret key of this recipient, so nothing was encrypted.",
)

class SigningKeyUnavailableException : PgpMessageException("This key cannot sign.")

class UnsupportedRecipientKeyException(val algorithmId: Int) : PgpMessageException(
    "this key uses algorithm $algorithmId, which this version cannot read; refusing to encrypt to it",
)

class UnsupportedSigningKeyException(val algorithmId: Int) : PgpMessageException(
    "This key uses algorithm $algorithmId, which this version cannot read. Signing was refused.",
)

class SignerKeyNotFoundException(val keyId: Long) : PgpMessageException(
    "No imported key matches the signature's key ID ${"%016X".format(keyId)}. " +
        "Import the sender's public key to verify, or use Decrypt to read it unverified.",
)

/** Clear-sign verification checks only the certificate the user chose. */
class NotSignedBySelectedKeyException(val keyId: Long) : PgpMessageException(
    "This message was not signed by the selected key.",
)

class SignerKeyInvalidException(val reason: Reason) : PgpMessageException(reason.description) {
    enum class Reason(val description: String) {
        REVOKED("The key that signed this message has been revoked."),
        BEFORE_KEY_CREATION("The signature is dated before the key that made it."),
        KEY_EXPIRED("The key that signed this message had expired when it was signed."),
        SIGNATURE_EXPIRED("This signature has expired."),
        INVALID_BINDING("The signing key is not validly bound to an imported key."),
    }
}

class SignatureMismatchException : PgpMessageException("The signature does not match this message.")

class MessageNotSignedException : PgpMessageException("This message is not signed. Use Decrypt instead.")

class NotEncryptedToKeyException : PgpMessageException("This message was not encrypted to the selected key.")

class UnprotectedMessageException : PgpMessageException("This message has no integrity protection and was refused.")

class UnsupportedMessageException(val reason: Reason) : PgpMessageException(reason.description) {
    enum class Reason(val description: String) {
        MULTIPLE_SIGNATURES("This message carries more than one signature, which this version cannot verify."),
        UNSUPPORTED_FORMAT("This message is not in a form this version can read."),
        UNSIGNED_CONTENT("This text has content outside the signed message, which the signature does not cover."),
    }
}
