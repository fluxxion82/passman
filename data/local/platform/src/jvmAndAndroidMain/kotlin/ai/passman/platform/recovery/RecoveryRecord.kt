package ai.passman.platform.recovery

import ai.passman.domain.settings.model.PortableVaultRecoveryFormat
import java.util.Base64
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import kotlinx.serialization.json.Json

@Serializable
internal class RecoveryRecord(
    val format: String,
    val secret: String,
    val legacySecret: String? = null,
    val legacyCertPin: String? = null,
    @Transient val version: Byte = VERSION,
) {
    init {
        require(format == BASE64_URL || format == BIP39)
        require(secret.isNotEmpty() && legacySecret != "")
        if (legacyCertPin != null) {
            val pin = Base64.getDecoder().decode(legacyCertPin)
            try {
                require(pin.size == PIN_BYTES)
            } finally {
                pin.fill(0)
            }
        }
    }

    val recoveryFormat: PortableVaultRecoveryFormat
        get() = if (format == BASE64_URL) PortableVaultRecoveryFormat.LegacyBase64Url
        else PortableVaultRecoveryFormat.Bip39English24

    val p12Password: String get() = legacySecret ?: secret

    fun encodeV3(): ByteArray {
        val json = Json.encodeToString(this).encodeToByteArray()
        try {
            return byteArrayOf(VERSION) + json
        } finally {
            json.fill(0)
        }
    }

    companion object {
        const val VERSION: Byte = 3
        const val BASE64_URL = "base64url-v1"
        const val BIP39 = "bip39-en-24-v1"
        const val PIN_BYTES = 32

        fun decodeV3(bytes: ByteArray): RecoveryRecord {
            try {
                return Json.decodeFromString<RecoveryRecord>(bytes.decodeToString(1, throwOnInvalidSequence = true))
            } catch (_: IllegalArgumentException) {
                // The JSON decoder can include the secret in its diagnostic.
                throw IllegalArgumentException("invalid portable recovery record")
            }
        }
    }
}
