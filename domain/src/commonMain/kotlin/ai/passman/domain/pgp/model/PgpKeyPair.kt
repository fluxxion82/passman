package ai.passman.domain.pgp.model

data class PgpKeyPair(
    val publicKey: PgpKey,
    val secretKey: PgpKey?,
    /** Picker eligibility when listed. The operation must recheck the key before use. */
    val canSign: Boolean = secretKey != null,
)
