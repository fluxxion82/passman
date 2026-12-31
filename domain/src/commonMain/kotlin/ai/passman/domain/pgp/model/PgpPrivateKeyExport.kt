package ai.passman.domain.pgp.model

data class PgpPrivateKeyExport(
    val path: String,
    /** A file can contain both the exported ring and a copy that could not be fully checked. */
    val unreadableFiles: List<String> = emptyList(),
) {
    override fun toString(): String = "PgpPrivateKeyExport(redacted)"
}
