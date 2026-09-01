package ai.passman.platform.service.mac

/**
 * A [MacSecurityApi] that behaves like the Secure Enclave without one.
 *
 * Sealing XORs with a per-tag mask, so a deleted key genuinely makes a blob unopenable — the
 * property every invalidation assertion depends on. A fake that remembered the plaintext would pass
 * those tests no matter what the service did.
 *
 * [biometryStateHash] is mutable so a test can do what a test cannot otherwise do: change the
 * enrolled fingerprint set.
 */
internal class FakeMacSecurityApi(
    var status: BiometryStatus = BiometryStatus.Available,
) : MacSecurityApi {

    private val keys = mutableMapOf<String, Byte>()
    private var nextMask: Byte = 1

    var stateHash: ByteArray? = byteArrayOf(1, 2, 3)
    var createFailure: NativeOutcome.Failure? = null
    var sealFailure: NativeOutcome.Failure? = null
    var unsealFailure: NativeOutcome.Failure? = null
    var deleteSucceeds: Boolean = true

    val deleted = mutableListOf<String>()
    val unsealReasons = mutableListOf<String>()

    fun hasKey(tag: String): Boolean = tag in keys

    override fun biometryStatus(): BiometryStatus = status

    override fun createKey(tag: String): NativeOutcome<Unit> {
        createFailure?.let { return it }
        keys[tag] = nextMask++
        return NativeOutcome.Success(Unit)
    }

    override fun seal(tag: String, plaintext: ByteArray): NativeOutcome<ByteArray> {
        sealFailure?.let { return it }
        val mask = keys[tag] ?: return itemNotFound()
        return NativeOutcome.Success(ByteArray(plaintext.size) { (plaintext[it].toInt() xor mask.toInt()).toByte() })
    }

    override fun unseal(tag: String, blob: ByteArray, reason: String): NativeOutcome<ByteArray> {
        unsealReasons += reason
        unsealFailure?.let { return it }
        val mask = keys[tag] ?: return itemNotFound()
        return NativeOutcome.Success(ByteArray(blob.size) { (blob[it].toInt() xor mask.toInt()).toByte() })
    }

    override fun deleteKey(tag: String): Boolean {
        deleted += tag
        if (!deleteSucceeds) return false
        keys.remove(tag)
        return true
    }

    override fun biometryStateHash(): ByteArray? = stateHash

    private fun itemNotFound() =
        NativeOutcome.Failure(OS_STATUS_DOMAIN, ERR_SEC_ITEM_NOT_FOUND, "no such key")
}
