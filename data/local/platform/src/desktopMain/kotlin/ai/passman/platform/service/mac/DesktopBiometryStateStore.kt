package ai.passman.platform.service.mac

import ai.passman.platform.prefs.EncryptionSettingsFactory
import com.russhwolf.settings.Settings
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * The biometric-state snapshot, in the desktop preferences.
 *
 * **Not a secret, and the encryption around this store is not what protects anything.** The value is
 * an opaque blob that changes when the enrolled fingerprint set changes; knowing it grants nothing,
 * and altering it grants nothing either — the Secure Enclave enforces the ACL regardless, so the
 * worst an attacker achieves by tampering is a needless re-enrolment prompt for the user. It lives
 * here rather than beside the sealed password because it is per-key bookkeeping, not part of the
 * enrolment: `BiometricUnlockStore` holds one `WrappedSecret` per account and has no room for it
 * without a contract change that every platform would then carry for one platform's benefit.
 *
 * Its own node, so clearing an account's enrolment cannot take it and vice versa — each is removed
 * explicitly by the code that owns it.
 */
@OptIn(ExperimentalEncodingApi::class)
internal class DesktopBiometryStateStore(
    encryptedFactory: EncryptionSettingsFactory,
) : BiometryStateStore {

    private val settings: Settings by lazy { encryptedFactory.createEncrypted(PREFS_NAME) }

    override fun read(alias: String): ByteArray? =
        settings.getStringOrNull(key(alias))
            ?.let { runCatching { Base64.decode(it) }.getOrNull() }

    override fun write(alias: String, hash: ByteArray) {
        settings.putString(key(alias), Base64.encode(hash))
    }

    override fun remove(alias: String) {
        settings.remove(key(alias))
    }

    /** Namespaced by alias: one machine, several accounts, one state each. */
    private fun key(alias: String) = "$KEY_PREFIX$alias"

    private companion object {
        const val PREFS_NAME = "biometry_state"
        const val KEY_PREFIX = "state."
    }
}
