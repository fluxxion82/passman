package ai.passman.domain.pgp.model

data class PgpPrivateKeyExport(
    val path: String,
    /**
     * Names of unreadable files, unidentified secret keys and files with an unchecked copy of this key.
     * A file can contain both the exported ring and a copy that could not be fully checked.
     */
    val unreadableFiles: List<String> = emptyList(),
) {
    override fun toString(): String = "PgpPrivateKeyExport(redacted)"
}
