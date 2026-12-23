package ai.passman.domain.pgp.model

data class PgpKeyPair(
    val publicKey: PgpKey,
    val secretKey: PgpKey?,
    /** Picker eligibility when listed. The operation must recheck the key before use. */
    val canSign: Boolean = secretKey != null,
    /**
     * False when the certificate is known only from the secret ring. A deliberate secret-only
     * import and an interrupted creation look the same on disk.
     */
    val hasPublicKeyFile: Boolean = true,
)
