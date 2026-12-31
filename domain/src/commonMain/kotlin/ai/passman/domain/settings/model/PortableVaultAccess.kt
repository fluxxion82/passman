package ai.passman.domain.settings.model

import ai.passman.domain.base.REDACTED

/**
 * The offline-recovery material a signed-in user explicitly requested from Settings.
 *
 * The recovery password is intentionally not persisted in preferences or attached to [AppUser].
 * It is shown only after the profile's normal keyring-backed login, then cleared by the screen.
 */
data class PortableVaultAccess(
    val profileDirectory: String,
    val pkcs12Path: String?,
    val certificatePath: String?,
    val vaultPath: String,
    val recoveryPassword: String,
    val recoveryFormat: PortableVaultRecoveryFormat,
    val status: PortableVaultStatus,
    val previousRecoveryPassword: String? = null,
) {
    val canUpgrade: Boolean
        get() = status == PortableVaultStatus.UpgradePending ||
            (recoveryFormat == PortableVaultRecoveryFormat.LegacyBase64Url &&
                (status == PortableVaultStatus.Ready || status == PortableVaultStatus.NeedsP12))

    override fun toString() =
        "PortableVaultAccess(profileDirectory=$profileDirectory, pkcs12Path=$pkcs12Path, " +
            "certificatePath=$certificatePath, vaultPath=$vaultPath, recoveryPassword=$REDACTED, " +
            "recoveryFormat=$recoveryFormat, status=$status, previousRecoveryPassword=$REDACTED)"
}

enum class PortableVaultStatus { Ready, UpgradePending, NeedsP12, NotConverted, Unreadable }

/** The caller returns the same proposal after the user saves the phrase. */
abstract class PortableVaultUpgradeProposal(
    val username: String,
    val phrase: String,
    val isNew: Boolean = true,
) {
    final override fun toString() = "PortableVaultUpgradeProposal(phrase=$REDACTED)"
}

enum class PortableVaultRecoveryFormat {
    /** The Base64URL recovery password used by the initial portable-vault release. */
    LegacyBase64Url,

    /** A standard English BIP39 phrase carrying 256 bits of entropy plus checksum. */
    Bip39English24,
}
