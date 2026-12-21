package ai.passman.platform.prefs.impl

import ai.passman.platform.prefs.EncryptionSettingsFactory
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.repository.PgpPreferences
import com.russhwolf.settings.Settings
import kotlinx.serialization.json.Json

class LocalPgpPreferences(
    encryptedFactory: EncryptionSettingsFactory,
) : PgpPreferences {
    private val settings: Settings = encryptedFactory.createEncrypted(PREFS_NAME)
    private val format = Json { ignoreUnknownKeys = true }

    override suspend fun getPgpKeyList(): List<PgpKey> {
        val raw = settings.getStringOrNull(PGP_LIST) ?: return emptyList()
        return runCatching { format.decodeFromString<List<PgpKey>>(migrateLegacyKeyTypes(raw)) }
            .getOrElse { emptyList() }
    }

    // Entries written before the ai.sterling.passman -> ai.passman rename carry the old
    // fully-qualified PgpKeyType discriminators; PgpKeyType now pins "secret"/"public".
    private fun migrateLegacyKeyTypes(raw: String): String = raw
        .replace("\"ai.sterling.passman.domain.pgp.model.PgpKeyType.Secret\"", "\"secret\"")
        .replace("\"ai.sterling.passman.domain.pgp.model.PgpKeyType.Public\"", "\"public\"")

    override suspend fun addPgpKey(pgpKey: PgpKey) {
        val current = getPgpKeyList().toMutableList()
        current.add(pgpKey)
        settings.putString(PGP_LIST, format.encodeToString(current))
    }

    override suspend fun addPgpKeys(pgpKeys: List<PgpKey>) {
        val current = getPgpKeyList().toMutableList()
        current.addAll(pgpKeys)
        settings.putString(PGP_LIST, format.encodeToString(current))
    }

    override suspend fun getPreferredSigningKeyFingerprint(userName: String): String? =
        catchingCancellable {
            // The same slot used to hold a decimal Long. It cannot identify a certificate safely.
            settings.getStringOrNull("$PREFERRED_SIGNING_KEY_PREFIX$userName")
                ?.takeIf { it.length == 32 || it.length == 40 || it.length == 64 }
                ?.takeIf { value -> value.all { it in '0'..'9' || it in 'A'..'F' || it in 'a'..'f' } }
                ?.uppercase()
        }.getOrNull()

    override suspend fun setPreferredSigningKeyFingerprint(userName: String, fingerprint: String) {
        settings.putString("$PREFERRED_SIGNING_KEY_PREFIX$userName", fingerprint)
    }

    // Keyed per account: the store is shared by every account on the device, and one user's
    // auto-import (or later deletion) must not decide another's. Plain key suffix — Settings
    // keys are opaque map keys, unlike store NAMES (see LocalTrustedDevicesRepository).
    override suspend fun isDeveloperKeyImported(userName: String): Boolean =
        settings.getBoolean(developerKeyImportedKey(userName), false)

    override suspend fun setDeveloperKeyImported(userName: String) {
        settings.putBoolean(developerKeyImportedKey(userName), true)
    }

    private fun developerKeyImportedKey(userName: String) = "$DEVELOPER_KEY_IMPORTED_PREFIX$userName"

    private companion object {
        const val PREFS_NAME = "pgp_prefs"
        const val PGP_LIST = "pgp_keys"
        const val PREFERRED_SIGNING_KEY_PREFIX = "preferred_signing_key_"
        const val DEVELOPER_KEY_IMPORTED_PREFIX = "developer_key_imported_"
    }
}
