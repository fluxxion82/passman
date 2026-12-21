package ai.passman.domain.pgp.model

/** The text covered by a clear signature, with LF between lines. */
data class PgpVerifiedText(val text: String, val signature: PgpSignatureStatus.Verified) {
    override fun toString(): String = "PgpVerifiedText(text=***, signature=$signature)"
}
