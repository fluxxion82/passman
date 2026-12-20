package ai.passman.domain.pgp.model

/** Selects a primary certificate in a file that may contain several unrelated keys. */
data class PgpKeyRef(val path: String, val primaryFingerprint: String) {
    init {
        require(path.isNotBlank() && primaryFingerprint.isNotBlank())
    }

    override fun toString() = "PgpKeyRef(redacted)"
}
