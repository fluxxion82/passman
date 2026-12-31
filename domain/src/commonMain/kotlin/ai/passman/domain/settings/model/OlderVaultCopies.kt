package ai.passman.domain.settings.model

/** Confirmation must return the original review, never a list of paths supplied by the screen. */
abstract class OlderVaultCopies(val files: List<OlderVaultCopy>)

data class OlderVaultCopy(
    val name: String,
    val format: OlderVaultFormat,
    val status: OlderVaultCopyStatus,
    val modifiedAtMs: Long? = null,
    val entryCount: Int? = null,
    val extraEntryCount: Int? = null,
)

enum class OlderVaultFormat { Current, PortableRsa, Rsa, SuiteFive, Unknown }

enum class OlderVaultCopyStatus {
    Ready, Unreadable, Unsafe, UnrecognizedName, InvalidContents, Changed, VaultChanged, Removed, Failed, Kept,
}
