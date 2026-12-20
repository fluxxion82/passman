package ai.passman.domain.connectivity

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.connectivity.model.DeviceIdentityBundle
import ai.passman.domain.connectivity.model.TrustedDevice
import ai.passman.domain.connectivity.repository.TrustedDevicesRepository
import ai.passman.domain.connectivity.service.FingerprintService
import ai.passman.domain.initialization.models.UserState
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.Password
import ai.passman.domain.user.repository.UserPreferences
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf

/** The account and session every ceremony in these tests is begun and confirmed under. */
internal val PAIRING_OWNER = PairingOwner(account = "alice", session = "session-1")

internal const val PAIRING_PEER_HOST = "192.0.2.55"

/** One distinct identity per [fill], with the key lengths [DeviceIdentityBundle] insists on. */
internal fun pairingBundle(fill: Byte): DeviceIdentityBundle = DeviceIdentityBundle(
    rsaSpki = ByteArray(294) { fill },
    hybridPublicKey = ByteArray(32 + 2 + 1_184) { fill }.also {
        it[32] = 0x04
        it[33] = 0xA0.toByte()
    },
    mldsaPublicKey = ByteArray(1_952) { fill },
    capabilityBits = DeviceIdentityBundle.CAPABILITY_PASSWORDS,
)

/** The pairing seam with a deterministic digest, so a test can name the exact pin a record holds.
 * The real primitives are pinned by the RFC 4231 known-answer test over the platform services. */
internal class FakePairingFingerprints(
    private val own: DeviceIdentityBundle,
    private val peer: DeviceIdentityBundle,
) : FingerprintService {
    override fun digest(bytes: ByteArray): ByteArray {
        val out = ByteArray(DIGEST_BYTES)
        out[0] = bytes.size.toByte()
        out[1] = (bytes.size ushr 8).toByte()
        bytes.forEachIndexed { index, byte ->
            val slot = 2 + index % (DIGEST_BYTES - 2)
            out[slot] = (out[slot] + byte + index).toByte()
        }
        return out
    }

    override fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray = digest(digest(key) + data)

    override fun fingerprintOf(publicKeyBytes: ByteArray): String =
        digest(publicKeyBytes).joinToString(":") { byte ->
            val value = byte.toInt() and 0xFF
            "${HEX[value shr 4]}${HEX[value and 0xF]}"
        }

    override suspend fun getOwnFingerprint(): Outcome<String> = Outcome.Success(fingerprintOf(own.rsaSpki))

    override suspend fun fetchPeerFingerprint(host: String, port: Int): Outcome<String> =
        Outcome.Success(fingerprintOf(peer.rsaSpki))

    override suspend fun getOwnDeviceIdentityBundle(): Outcome<DeviceIdentityBundle> = Outcome.Success(own)

    override suspend fun fetchPeerDeviceIdentityBundle(host: String, port: Int): Outcome<DeviceIdentityBundle> =
        Outcome.Success(peer)

    override suspend fun pushDeviceIdentityBundle(
        bundle: DeviceIdentityBundle,
        host: String,
        port: Int,
        proofBase64Url: String?,
    ): Outcome<Unit> = Outcome.Success(Unit)

    override fun randomBytes(count: Int): ByteArray = ByteArray(count) { it.toByte() }

    private companion object {
        const val DIGEST_BYTES = 32
        const val HEX = "0123456789ABCDEF"
    }
}

/** An in-memory store whose [add] replaces by name or normalised fingerprint. */
internal class FakeTrustedDevices(vararg initial: TrustedDevice) : TrustedDevicesRepository {
    val devices = initial.toMutableList()

    override fun observeAll(): Flow<List<TrustedDevice>> = flowOf(devices.toList())

    override suspend fun getAll(): List<TrustedDevice> = devices.toList()

    override suspend fun add(device: TrustedDevice, expectedOwner: PairingOwner): Boolean {
        val fingerprint = device.fingerprint.replace(":", "").lowercase()
        devices.removeAll { it.name == device.name || it.fingerprint.replace(":", "").lowercase() == fingerprint }
        devices += device
        return true
    }

    override suspend fun remove(name: String) {
        devices.removeAll { it.name == name }
    }

    override suspend fun getByHost(host: String): TrustedDevice? = devices.singleOrNull { it.lastHost == host }

    override suspend fun updateLastSync(name: String, host: String, timestampMs: Long) = Unit

    override suspend fun updateHost(name: String, host: String) = Unit

    override suspend fun updateAllowedOps(name: String, allowedOps: Set<String>) = Unit

    override suspend fun markSignedHybridPairingsForReverification() = Unit
}

/** Answers only the two things [PairingOwner.current] samples; everything else fails loudly. */
internal class FakePairingUser(private val owner: PairingOwner = PAIRING_OWNER) : UserPreferences {
    override suspend fun getUser(): AppUser =
        owner.account?.let { AppUser.LoggedIn(it, Password("hash", "salt")) } ?: AppUser.Anonymous

    override suspend fun getSessionId(): String = owner.session

    override suspend fun upsert(user: AppUser): Unit = unused("upsert")
    override suspend fun getStoredCredentials(username: String): Password? = unused("getStoredCredentials")
    override suspend fun getUserState(): UserState? = unused("getUserState")
    override suspend fun setUserState(state: UserState): Unit = unused("setUserState")
    override suspend fun clear(): Unit = unused("clear")

    private fun unused(name: String): Nothing = error("the pairing ceremony must not reach for $name")
}
