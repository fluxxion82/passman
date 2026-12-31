package ai.passman.domain.settings.model

/** Confirmation must return the original review, never a list of paths supplied by the screen. */
abstract class OlderVaultCopies(val username: String, val files: List<OlderVaultCopy>)

data class OlderVaultCopy(
    val name: String,
    val format: OlderVaultFormat,
    val status: OlderVaultCopyStatus,
    val modifiedAtMs: Long? = null,
    val entryCount: Int? = null,
    val extraEntryCount: Int? = null,
) {
    fun isMarkedForRemoval(chosen: Set<String>): Boolean =
        status == OlderVaultCopyStatus.Ready || (status == OlderVaultCopyStatus.HasOwnEntries && name in chosen)
}

enum class OlderVaultFormat { Current, PortableRsa, Rsa, SuiteFive, Unknown }

enum class OlderVaultCopyStatus {
    Ready, HasOwnEntries, Unreadable, Unsafe, UnrecognizedName, InvalidContents, Changed, VaultChanged, Removed, Failed, Kept,
}
