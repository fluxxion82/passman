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
    /** The biometric state each key was created under — the fake's stand-in for the ACL. */
    private val keyState = mutableMapOf<String, ByteArray?>()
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

    /**
     * True by default, because every other test is about a machine where the gate is real.
     *
     * Settable so the one test that matters can model the machine where it is not: an Enclave that
     * accepts `biometryCurrentSet` and then never enforces it.
     */
    var gateEnforced: Boolean = true

    override fun biometricGateEnforced(): Boolean = gateEnforced

    override fun createKey(tag: String): NativeOutcome<Unit> {
        createFailure?.let { return it }
        keys[tag] = nextMask++
        keyState[tag] = stateHash?.copyOf()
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
        // `biometryCurrentSet`, modelled. A key created under one enrolled fingerprint set cannot be
        // used once that set changes, and the Enclave reports it with the *ambiguous* code — the
        // same one an ordinary mismatch gives. Without this the suite would pass against a key
        // created with `biometryAny` or `userPresence`, which is to say against no security property
        // at all; the service's own state comparison is what has to catch it first.
        val createdUnder = keyState[tag]
        val now = stateHash
        if (createdUnder != null && now != null && !createdUnder.contentEquals(now)) {
            return NativeOutcome.Failure(OS_STATUS_DOMAIN, ERR_SEC_AUTH_FAILED, "ACL no longer satisfiable")
        }
        return NativeOutcome.Success(ByteArray(blob.size) { (blob[it].toInt() xor mask.toInt()).toByte() })
    }

    override fun deleteKey(tag: String): Boolean {
        deleted += tag
        if (!deleteSucceeds) return false
        keys.remove(tag)
        keyState.remove(tag)
        return true
    }

    override fun biometryStateHash(): ByteArray? = stateHash

    private fun itemNotFound() =
        NativeOutcome.Failure(OS_STATUS_DOMAIN, ERR_SEC_ITEM_NOT_FOUND, "no such key")
}
