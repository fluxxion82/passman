package ai.passman.domain.pgp.model

data class PgpDecryption(val output: String, val signature: PgpSignatureStatus) {
    /** Keeps decrypted content out of logs. */
    override fun toString(): String = "PgpDecryption(output=***, signature=$signature)"
}

sealed interface PgpSignatureStatus {
    data object Unsigned : PgpSignatureStatus

    /** The message claims these ids. None has been checked, and a signature may give no id. */
    data class Unchecked(val claimedSignerKeyIds: List<Long>) : PgpSignatureStatus

    /** Exactly one signature verified against an imported key. [userId] is the key's own unverified label. */
    data class Verified(val primaryFingerprint: String, val signingKeyId: Long, val userId: String?) : PgpSignatureStatus
}
