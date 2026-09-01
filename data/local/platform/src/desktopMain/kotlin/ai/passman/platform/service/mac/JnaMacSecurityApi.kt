package ai.passman.platform.service.mac

import ai.passman.logging.KLogger
import com.sun.jna.Function
import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.NativeLibrary
import com.sun.jna.Pointer
import com.sun.jna.ptr.PointerByReference

/**
 * The C surface of CoreFoundation this binding needs. Plain C functions, no varargs anywhere.
 *
 * `CFIndex` is a signed 64-bit integer on every platform this runs on, hence [Long];
 * `CFStringEncoding` is a `UInt32`, hence [Int].
 */
internal interface CoreFoundationLib : Library {
    fun CFRelease(cf: Pointer)
    fun CFDictionaryCreate(
        allocator: Pointer?,
        keys: Array<Pointer>,
        values: Array<Pointer>,
        numValues: Long,
        keyCallBacks: Pointer?,
        valueCallBacks: Pointer?,
    ): Pointer?

    fun CFDataCreate(allocator: Pointer?, bytes: ByteArray, length: Long): Pointer?
    fun CFDataGetLength(theData: Pointer): Long
    fun CFDataGetBytePtr(theData: Pointer): Pointer?
    fun CFNumberCreate(allocator: Pointer?, theType: Long, valuePtr: Pointer): Pointer?
    fun CFErrorGetDomain(err: Pointer): Pointer?
    fun CFErrorGetCode(err: Pointer): Long
    fun CFErrorCopyDescription(err: Pointer): Pointer?
    fun CFStringGetLength(theString: Pointer): Long
    fun CFStringGetMaximumSizeForEncoding(length: Long, encoding: Int): Long
    fun CFStringGetCString(theString: Pointer, buffer: ByteArray, bufferSize: Long, encoding: Int): Byte
}

/** The C surface of the Security framework this binding needs. Plain C functions, no varargs. */
internal interface SecurityFrameworkLib : Library {
    fun SecAccessControlCreateWithFlags(
        allocator: Pointer?,
        protection: Pointer,
        flags: Long,
        error: PointerByReference?,
    ): Pointer?

    fun SecKeyCreateRandomKey(parameters: Pointer, error: PointerByReference?): Pointer?
    fun SecKeyCopyPublicKey(key: Pointer): Pointer?
    fun SecKeyCreateEncryptedData(key: Pointer, algorithm: Pointer, plaintext: Pointer, error: PointerByReference?): Pointer?
    fun SecKeyCreateDecryptedData(key: Pointer, algorithm: Pointer, ciphertext: Pointer, error: PointerByReference?): Pointer?
    fun SecItemCopyMatching(query: Pointer, result: PointerByReference?): Int
    fun SecItemDelete(query: Pointer): Int
    fun SecCopyErrorMessageString(status: Int, reserved: Pointer?): Pointer?
}

/**
 * [MacSecurityApi] against the real Security and LocalAuthentication frameworks, over JNA.
 *
 * ## The rules this file lives by
 *
 * - **Data-protection keychain only.** Every `SecItem`/`SecKey` dictionary carries
 *   `kSecUseDataProtectionKeychain = true`, and there is deliberately no fallback.
 *
 *   An earlier version of this file used the legacy keychain, on the reasoning that the
 *   `keychain-access-groups` entitlement kills an unentitled process and the Enclave key "comes out
 *   identical" without it. The first half is true of an *unauthorised* claim; the second half is
 *   false, and was measured on key creation rather than on the guarantee. The legacy keychain
 *   accepts an access control carrying `biometryCurrentSet`, reports success, stores the key with
 *   no access control at all, and then decrypts for anyone. Measured both ways on this hardware:
 *   signed with the entitlement and an authorising profile, the same key refuses to decrypt with
 *   interaction suppressed; unsigned, it hands the plaintext straight back.
 *
 *   So there is nothing to fall back *to*. Without the entitlement key creation fails with
 *   `errSecMissingEntitlement`, [biometricGateEnforced] answers false, and the feature turns itself
 *   off — which is the correct outcome, and a far better one than a keychain that silently drops
 *   the only thing protecting the master password.
 * - **CF ownership.** Anything returned by a `*Create*`/`*Copy*` function — including the
 *   `CFErrorRef` written to an out-parameter — is +1 and is released in a `finally` ([CfScope]).
 *   `*Get*` functions ([CoreFoundationLib.CFErrorGetDomain]) follow the Get rule and are not
 *   released.
 * - **No varargs `objc_msgSend`.** On arm64 a variadic declaration puts arguments on the stack
 *   while the method expects them in registers — silent garbage, only on Apple Silicon. Every
 *   Objective-C call goes through a fixed-signature invocation ([msgSendPointer] and friends).
 * - **Autorelease pools.** JNA threads have none, so every Objective-C-touching sequence runs
 *   inside `objc_autoreleasePoolPush`/`Pop`. The `NSError` out-parameter of
 *   `canEvaluatePolicy:error:` and the `evaluatedPolicyDomainState` NSData are autoreleased —
 *   the pool owns them and this code must not release them (it copies what it needs before the
 *   pool pops).
 * - **Per-operation authentication is preserved structurally.** A fresh `LAContext` per call,
 *   `invalidate`d in a `finally`; `touchIDAuthenticationAllowableReuseDuration` is never set; no
 *   `SecKeyRef` outlives the call that looked it up. Caching any of those would let the OS reuse
 *   a previous authentication and silently defeat the prompt-per-unlock guarantee.
 * - **Failures are data.** Nothing throws across [MacSecurityApi]: native failures come back as
 *   [NativeOutcome.Failure] carrying the real CFError domain and code, and JVM-side surprises are
 *   caught and folded into a synthetic domain that the mapping upstream treats as retryable.
 */
internal class JnaMacSecurityApi(
    /**
     * Prefixes the self-test tag, for the same reason [MacosBioAuthService] prefixes account tags:
     * two builds share one keychain access group. The self-test creates and deletes its key inside
     * a single call, so a collision needs both builds running at once — but when it happens one
     * build tears down the other's key mid-test, the measurement comes back false, and a working
     * feature switches itself off for reasons nothing in the logs would explain.
     */
    private val keyNamespace: String = "",
) : MacSecurityApi {

    private val selfTestTag = "$keyNamespace$SELF_TEST_TAG"

    private val cf: CoreFoundationLib = Native.load("CoreFoundation", CoreFoundationLib::class.java)
    private val sec: SecurityFrameworkLib = Native.load("Security", SecurityFrameworkLib::class.java)

    private val cfLibrary: NativeLibrary = NativeLibrary.getInstance("CoreFoundation")
    private val secLibrary: NativeLibrary = NativeLibrary.getInstance("Security")
    private val objcLibrary: NativeLibrary = NativeLibrary.getInstance("objc")

    init {
        // Forces LocalAuthentication into the process so `objc_getClass("LAContext")` resolves.
        // JNA caches the handle in a static map, so the framework stays loaded.
        NativeLibrary.getInstance("LocalAuthentication")
    }

    // -- Objective-C runtime -----------------------------------------------------------------

    private val objcGetClass: Function = objcLibrary.getFunction("objc_getClass")
    private val selRegisterName: Function = objcLibrary.getFunction("sel_registerName")
    private val autoreleasePoolPush: Function = objcLibrary.getFunction("objc_autoreleasePoolPush")
    private val autoreleasePoolPop: Function = objcLibrary.getFunction("objc_autoreleasePoolPop")
    private val msgSend: Function = objcLibrary.getFunction("objc_msgSend")

    private fun selector(name: String): Pointer =
        requireNotNull(selRegisterName.invokePointer(arrayOf<Any>(name))) { "sel_registerName($name)" }

    private val selAlloc = selector("alloc")
    private val selInit = selector("init")
    private val selRelease = selector("release")
    private val selInvalidate = selector("invalidate")
    private val selSetInteractionNotAllowed = selector("setInteractionNotAllowed:")
    private val selCanEvaluatePolicyError = selector("canEvaluatePolicy:error:")
    private val selEvaluatedPolicyDomainState = selector("evaluatedPolicyDomainState")
    private val selLength = selector("length")
    private val selBytes = selector("bytes")
    private val selCode = selector("code")

    /**
     * Fixed-signature `objc_msgSend` invocations. Each helper hands JNA a complete, non-variadic
     * argument list, so libffi prepares an ordinary fixed call and the arm64 register convention
     * is honoured. Declaring `objc_msgSend` once with varargs instead would push the trailing
     * arguments onto the stack while the receiver reads registers — silent garbage, Apple Silicon
     * only. Do not "simplify" these into one variadic binding.
     */
    private fun msgSendPointer(receiver: Pointer, sel: Pointer): Pointer? =
        msgSend.invokePointer(arrayOf<Any>(receiver, sel))

    /** `objc_msgSend` for `-(void)` methods with no arguments. */
    private fun msgSendVoid(receiver: Pointer, sel: Pointer) {
        msgSend.invokeVoid(arrayOf<Any>(receiver, sel))
    }

    /** `objc_msgSend` for exactly `-(void)setFlag:(BOOL)value`. */
    private fun msgSendVoidBool(receiver: Pointer, sel: Pointer, value: Boolean) {
        msgSend.invokeVoid(arrayOf<Any>(receiver, sel, if (value) 1.toByte() else 0.toByte()))
    }

    /** `objc_msgSend` for `-(NSInteger)`/`-(NSUInteger)` getters. */
    private fun msgSendLong(receiver: Pointer, sel: Pointer): Long =
        msgSend.invokeLong(arrayOf<Any>(receiver, sel))

    /**
     * `objc_msgSend` for exactly `-(BOOL)canEvaluatePolicy:(NSInteger)policy error:(NSError **)err`.
     * The return is read as a byte, not a 32-bit boolean: `BOOL` is one byte on arm64 and the
     * callee owes nothing about the upper bits of the return register.
     */
    private fun msgSendBoolPolicyError(receiver: Pointer, sel: Pointer, policy: Long, error: PointerByReference): Boolean {
        val raw = msgSend.invoke(java.lang.Byte.TYPE, arrayOf(receiver, sel, policy, error)) as Byte
        return raw.toInt() != 0
    }

    /** JNA threads have no autorelease pool; without one, autoreleased framework objects leak. */
    private inline fun <T> inAutoreleasePool(block: () -> T): T {
        val pool = requireNotNull(autoreleasePoolPush.invokePointer(EMPTY_ARGS)) { "objc_autoreleasePoolPush" }
        try {
            return block()
        } finally {
            autoreleasePoolPop.invokeVoid(arrayOf<Any>(pool))
        }
    }

    // -- CF constants ------------------------------------------------------------------------

    /** `kSec*`/`kCF*` string constants are exported CFStringRef globals; read the pointer stored
     *  at the symbol's address. Rebuilding them from string literals would compare by pointer
     *  inside the frameworks and silently match nothing. */
    private fun secConstant(name: String): Pointer =
        secLibrary.getGlobalVariableAddress(name).getPointer(0)

    private fun cfConstant(name: String): Pointer =
        cfLibrary.getGlobalVariableAddress(name).getPointer(0)

    private val kSecClass = secConstant("kSecClass")
    private val kSecClassKey = secConstant("kSecClassKey")
    private val kSecAttrKeyType = secConstant("kSecAttrKeyType")
    private val kSecAttrKeyTypeECSECPrimeRandom = secConstant("kSecAttrKeyTypeECSECPrimeRandom")
    private val kSecAttrKeySizeInBits = secConstant("kSecAttrKeySizeInBits")
    private val kSecAttrTokenID = secConstant("kSecAttrTokenID")
    private val kSecAttrTokenIDSecureEnclave = secConstant("kSecAttrTokenIDSecureEnclave")
    private val kSecPrivateKeyAttrs = secConstant("kSecPrivateKeyAttrs")
    private val kSecAttrIsPermanent = secConstant("kSecAttrIsPermanent")
    private val kSecAttrApplicationTag = secConstant("kSecAttrApplicationTag")
    private val kSecAttrAccessControl = secConstant("kSecAttrAccessControl")
    private val kSecAttrAccessibleWhenUnlockedThisDeviceOnly = secConstant("kSecAttrAccessibleWhenUnlockedThisDeviceOnly")
    private val kSecReturnRef = secConstant("kSecReturnRef")
    private val kSecUseDataProtectionKeychain = secConstant("kSecUseDataProtectionKeychain")
    private val kSecUseAuthenticationContext = secConstant("kSecUseAuthenticationContext")
    private val eciesAlgorithm = secConstant("kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM")

    private val kCFBooleanTrue = cfConstant("kCFBooleanTrue")
    private val kCFBooleanFalse = cfConstant("kCFBooleanFalse")

    /** These two symbols are the callback *structs* themselves, not pointers to them, so the
     *  symbol address is exactly what `CFDictionaryCreate` wants. */
    private val kCFTypeDictionaryKeyCallBacks: Pointer =
        cfLibrary.getGlobalVariableAddress("kCFTypeDictionaryKeyCallBacks")
    private val kCFTypeDictionaryValueCallBacks: Pointer =
        cfLibrary.getGlobalVariableAddress("kCFTypeDictionaryValueCallBacks")

    // -- CF ownership ------------------------------------------------------------------------

    /** Collects +1 CF objects (the Create/Copy rule) and releases every one in the `finally` of
     *  [cfScope], newest first. Nothing registered here may escape the scope un-copied. */
    private inner class CfScope {
        private val owned = ArrayList<Pointer>()
        fun <P : Pointer> own(p: P): P {
            owned.add(p)
            return p
        }

        fun releaseAll() {
            for (i in owned.indices.reversed()) cf.CFRelease(owned[i])
        }
    }

    /**
     * A CF ownership scope, inside an autorelease pool.
     *
     * The pool is here rather than at each call site because every native path in this file goes
     * through this function, and the Security framework autoreleases on paths that look purely
     * C-level: `SecKeyCreateDecryptedData` starts LocalAuthentication machinery in-process, which
     * is Objective-C. Without a pool on the thread the runtime parks those objects in a
     * placeholder pool that never drains, so a Dispatchers.IO thread accumulates them for as long
     * as it lives. Ordering matters: the scope's own +1 releases run first, then the pool pops.
     */
    private inline fun <T> cfScope(block: (CfScope) -> T): T = inAutoreleasePool {
        val scope = CfScope()
        try {
            block(scope)
        } finally {
            scope.releaseAll()
        }
    }

    // -- CF helpers --------------------------------------------------------------------------

    private fun cfData(bytes: ByteArray): Pointer =
        requireNotNull(cf.CFDataCreate(null, bytes, bytes.size.toLong())) { "CFDataCreate" }

    private fun cfNumber(value: Int): Pointer {
        // CFNumberCreate copies the value out immediately; the 4 bytes only need to live past it.
        val storage = Memory(4)
        storage.setInt(0, value)
        return requireNotNull(cf.CFNumberCreate(null, K_CF_NUMBER_SINT32_TYPE, storage)) { "CFNumberCreate" }
    }

    private fun cfDict(vararg pairs: Pair<Pointer, Pointer>): Pointer {
        val keys = Array(pairs.size) { pairs[it].first }
        val values = Array(pairs.size) { pairs[it].second }
        return requireNotNull(
            cf.CFDictionaryCreate(
                null,
                keys,
                values,
                pairs.size.toLong(),
                kCFTypeDictionaryKeyCallBacks,
                kCFTypeDictionaryValueCallBacks,
            ),
        ) { "CFDictionaryCreate" }
    }

    private fun cfStringToString(string: Pointer): String {
        val length = cf.CFStringGetLength(string)
        val capacity = cf.CFStringGetMaximumSizeForEncoding(length, K_CF_STRING_ENCODING_UTF8) + 1
        val buffer = ByteArray(capacity.toInt().coerceAtLeast(1))
        if (cf.CFStringGetCString(string, buffer, buffer.size.toLong(), K_CF_STRING_ENCODING_UTF8).toInt() == 0) return ""
        val terminator = buffer.indexOf(0).let { if (it >= 0) it else buffer.size }
        return String(buffer, 0, terminator, Charsets.UTF_8)
    }

    private fun cfDataToBytes(data: Pointer): ByteArray {
        val length = cf.CFDataGetLength(data)
        if (length <= 0L) return ByteArray(0)
        val bytes = cf.CFDataGetBytePtr(data) ?: return ByteArray(0)
        return bytes.getByteArray(0, length.toInt())
    }

    /**
     * Folds a `CFErrorRef` out-parameter into a [NativeOutcome.Failure] and releases it: the error
     * written by a failed `*Create*` call is +1 and owned by the caller, unlike the autoreleased
     * `NSError` of `canEvaluatePolicy:error:`. The domain string from [CoreFoundationLib.CFErrorGetDomain]
     * follows the Get rule and is not released; the description from `CFErrorCopyDescription` is.
     */
    private fun consumeCfError(error: PointerByReference, fallbackMessage: String): NativeOutcome.Failure {
        val err = error.value ?: return NativeOutcome.Failure(JVM_DOMAIN, 0, fallbackMessage)
        try {
            val domain = cf.CFErrorGetDomain(err)?.let { cfStringToString(it) } ?: JVM_DOMAIN
            val code = cf.CFErrorGetCode(err)
            val description = cf.CFErrorCopyDescription(err)
            val message = description?.let {
                try {
                    cfStringToString(it)
                } finally {
                    cf.CFRelease(it)
                }
            }
            return NativeOutcome.Failure(domain, code, message ?: fallbackMessage)
        } finally {
            cf.CFRelease(err)
        }
    }

    private fun osStatusFailure(status: Int): NativeOutcome.Failure {
        val message = sec.SecCopyErrorMessageString(status, null)?.let {
            try {
                cfStringToString(it)
            } finally {
                cf.CFRelease(it)
            }
        }
        return NativeOutcome.Failure(OS_STATUS_DOMAIN, status.toLong(), message)
    }

    // -- MacSecurityApi ----------------------------------------------------------------------

    override fun biometryStatus(): BiometryStatus = try {
        biometryStatusImpl()
    } catch (t: Throwable) {
        KLogger.e { "biometryStatus: native call failed: ${t::class.simpleName}: ${t.message}" }
        BiometryStatus.Unavailable
    }

    override fun createKey(tag: String): NativeOutcome<Unit> = guarded("createKey") { createKeyImpl(tag) }

    override fun seal(tag: String, plaintext: ByteArray): NativeOutcome<ByteArray> =
        guarded("seal") { sealImpl(tag, plaintext) }

    override fun unseal(tag: String, blob: ByteArray, reason: String): NativeOutcome<ByteArray> =
        guarded("unseal") { unsealImpl(tag, blob) }

    override fun biometricGateEnforced(): Boolean = try {
        biometricGateEnforcedImpl()
    } catch (t: Throwable) {
        // Unmeasurable is not permission to assume it works.
        KLogger.e { "biometricGateEnforced: self-test failed: ${t::class.simpleName}: ${t.message}" }
        false
    }

    override fun deleteKey(tag: String): Boolean = try {
        deleteKeyImpl(tag)
    } catch (t: Throwable) {
        KLogger.e { "deleteKey: native call failed: ${t::class.simpleName}: ${t.message}" }
        false
    }

    override fun biometryStateHash(): ByteArray? = try {
        biometryStateHashImpl()
    } catch (t: Throwable) {
        KLogger.e { "biometryStateHash: native call failed: ${t::class.simpleName}: ${t.message}" }
        null
    }

    private inline fun <T> guarded(operation: String, block: () -> NativeOutcome<T>): NativeOutcome<T> = try {
        block()
    } catch (t: Throwable) {
        KLogger.e { "$operation: native call failed: ${t::class.simpleName}: ${t.message}" }
        NativeOutcome.Failure(JVM_DOMAIN, 0, "$operation: ${t::class.simpleName}: ${t.message}")
    }

    // -- implementations ---------------------------------------------------------------------

    private fun createKeyImpl(tag: String): NativeOutcome<Unit> = cfScope { scope ->
        // "Replacing any existing one": a second permanent key under the same tag would make every
        // later lookup ambiguous, so the old one goes first. This used to ignore the result on the
        // theory that a failed delete resurfaces as the create failing. It does not — a create
        // under an occupied tag succeeds, leaving two keys and an ambiguous lookup. Refusing here
        // is what keeps the tag single-valued.
        if (!deleteKeyImpl(tag)) {
            // Not an OSStatus failure: an `errSecItemNotFound` here would be read upstream as
            // PermanentlyInvalidated and tell the user their enrolment is gone for good. A tag
            // that would not clear is a retry, and the synthetic domain maps to exactly that.
            return@cfScope NativeOutcome.Failure(
                JVM_DOMAIN,
                0,
                "createKey: the existing key for this tag could not be removed",
            )
        }

        val aclError = PointerByReference()
        val acl = sec.SecAccessControlCreateWithFlags(
            null,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ACL_FLAGS,
            aclError,
        ) ?: return@cfScope consumeCfError(aclError, "SecAccessControlCreateWithFlags failed")
        scope.own(acl)

        val privateKeyAttrs = scope.own(
            cfDict(
                kSecAttrIsPermanent to kCFBooleanTrue,
                kSecAttrApplicationTag to scope.own(cfData(tag.toByteArray(Charsets.UTF_8))),
                kSecAttrAccessControl to acl,
            ),
        )
        val parameters = scope.own(
            cfDict(
                kSecAttrKeyType to kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeySizeInBits to scope.own(cfNumber(EC_KEY_SIZE_BITS)),
                kSecAttrTokenID to kSecAttrTokenIDSecureEnclave,
                kSecUseDataProtectionKeychain to kCFBooleanTrue,
                kSecPrivateKeyAttrs to privateKeyAttrs,
            ),
        )

        val keyError = PointerByReference()
        val key = sec.SecKeyCreateRandomKey(parameters, keyError)
            ?: return@cfScope consumeCfError(keyError, "SecKeyCreateRandomKey failed")
        // Owned by the scope and released before this method returns. The ref is never cached:
        // per-operation authentication depends on every use looking the key up fresh so the
        // Enclave applies the ACL each time.
        scope.own(key)
        NativeOutcome.Success(Unit)
    }

    /**
     * Looks the private key up by tag. The lookup itself never prompts — only *using* the key to
     * decrypt does — and the returned ref lives no longer than [scope].
     */
    private fun copyKeyRef(tag: String, scope: CfScope): NativeOutcome<Pointer> {
        val query = scope.own(
            cfDict(
                kSecClass to kSecClassKey,
                kSecAttrApplicationTag to scope.own(cfData(tag.toByteArray(Charsets.UTF_8))),
                kSecReturnRef to kCFBooleanTrue,
                kSecUseDataProtectionKeychain to kCFBooleanTrue,
            ),
        )
        val result = PointerByReference()
        val status = sec.SecItemCopyMatching(query, result)
        val ref = result.value
        return if (status == ERR_SEC_SUCCESS && ref != null) {
            NativeOutcome.Success(scope.own(ref))
        } else {
            osStatusFailure(status)
        }
    }

    private fun sealImpl(tag: String, plaintext: ByteArray): NativeOutcome<ByteArray> = cfScope { scope ->
        val privateKey = when (val lookup = copyKeyRef(tag, scope)) {
            is NativeOutcome.Failure -> return@cfScope lookup
            is NativeOutcome.Success -> lookup.value
        }
        // Public-key encryption needs no authorisation, so this whole path is promptless.
        val publicKey = sec.SecKeyCopyPublicKey(privateKey)
            ?: return@cfScope NativeOutcome.Failure(JVM_DOMAIN, 0, "SecKeyCopyPublicKey returned null")
        scope.own(publicKey)
        val data = scope.own(cfData(plaintext))
        val error = PointerByReference()
        val sealed = sec.SecKeyCreateEncryptedData(publicKey, eciesAlgorithm, data, error)
            ?: return@cfScope consumeCfError(error, "SecKeyCreateEncryptedData failed")
        scope.own(sealed)
        NativeOutcome.Success(cfDataToBytes(sealed))
    }

    /**
     * The Touch ID sheet appears here, raised by the OS as a precondition of the Enclave decrypt.
     * [reason] is accepted for the interface's sake but not wired into the sheet: the proven
     * recipe passes no operation prompt, and macOS names the requesting process in its own words.
     */
    private fun unsealImpl(tag: String, blob: ByteArray): NativeOutcome<ByteArray> = cfScope { scope ->
        val privateKey = when (val lookup = copyKeyRef(tag, scope)) {
            // errSecItemNotFound lands here and is mapped upstream to PermanentlyInvalidated:
            // a blob whose key is gone can never be opened again.
            is NativeOutcome.Failure -> return@cfScope lookup
            is NativeOutcome.Success -> lookup.value
        }
        val data = scope.own(cfData(blob))
        val error = PointerByReference()
        val opened = sec.SecKeyCreateDecryptedData(privateKey, eciesAlgorithm, data, error)
            ?: return@cfScope consumeCfError(error, "SecKeyCreateDecryptedData failed")
        scope.own(opened)
        NativeOutcome.Success(cfDataToBytes(opened))
    }

    /**
     * Delete *every* key under [tag], and report honestly whether the tag ended up empty.
     *
     * One `SecItemDelete` is not enough. The keychain identifies a `kSecClassKey` item by its
     * public-key hash, not by the application tag this code queries on, so several keys can live
     * under one tag — a second `SecKeyCreateRandomKey` with the same tag succeeds rather than
     * replacing — and a class-and-tag `SecItemDelete` then removes **one** of them and still
     * returns `errSecSuccess`. Confirmed against this machine's Enclave: two keys, one delete,
     * status 0, one key left standing.
     *
     * A single call would therefore answer "the tag is clear" while a key survives, which is wrong
     * in both directions that matter. [copyKeyRef] takes the first match of an ambiguous lookup, so
     * a survivor can be the key an unlock happens to find *after* the fingerprint matched — a
     * prompt that succeeds and still cannot open the blob, every time. And `discard` promises the
     * key is genuinely gone, which is the whole of what retires an enrolment.
     *
     * So: delete until the keychain says there is nothing left. The pass limit guards against a
     * query that keeps matching and never deletes; hitting it means the tag's state is unknown, and
     * reporting failure is the safe direction — a caller that retries costs a prompt, a caller
     * wrongly told the key is gone leaves one behind.
     */
    private fun deleteKeyImpl(tag: String): Boolean =
        // Both keychains, and the legacy one is not vestigial: a build before the entitlement
        // existed created its keys there, and those are exactly the keys that guard nothing. The
        // blob is what holds the password and is removed by the caller, but leaving an unprotected
        // Enclave key behind because this method stopped looking where it used to put them is not a
        // cleanup anyone would want to explain.
        deleteFrom(tag, kCFBooleanTrue) and deleteFrom(tag, kCFBooleanFalse)

    private fun deleteFrom(tag: String, dataProtection: Pointer): Boolean {
        repeat(MAX_DELETE_PASSES) {
            val status = cfScope { scope ->
                val query = scope.own(
                    cfDict(
                        kSecClass to kSecClassKey,
                        kSecAttrApplicationTag to scope.own(cfData(tag.toByteArray(Charsets.UTF_8))),
                        kSecUseDataProtectionKeychain to dataProtection,
                    ),
                )
                sec.SecItemDelete(query)
            }
            when {
                // Nothing left to delete is the state the caller asked for.
                status.toLong() == ERR_SEC_ITEM_NOT_FOUND -> return true
                // Nor can anything of ours be in a keychain this process cannot reach. Without the
                // entitlement the data-protection keychain refuses the query outright, and reading
                // that as a failed delete would be wrong twice over: it would report a surviving
                // key that cannot exist, and it would block the key *creation* that begins by
                // clearing the tag — turning "this build cannot use biometrics" into "this build
                // cannot delete", which is a much harder sentence to act on.
                status.toLong() == ERR_SEC_MISSING_ENTITLEMENT -> return true
                status != ERR_SEC_SUCCESS -> {
                    KLogger.e { "deleteKey: the keychain refused to delete this tag's key (OSStatus $status)" }
                    return false
                }
            }
        }
        KLogger.e { "deleteKey: keys under this tag kept reappearing after $MAX_DELETE_PASSES deletes" }
        return false
    }

    /**
     * Build a key the way an enrolment does, then try to open it with interaction refused.
     *
     * The tag is fixed and the key is torn down in a `finally`, so a crashed run leaves at most one
     * stray key that the next run deletes before creating its own. Nothing of the user's is touched:
     * the self-test never names an account's tag.
     */
    private fun biometricGateEnforcedImpl(): Boolean {
        try {
            if (createKeyImpl(selfTestTag) is NativeOutcome.Failure) {
                KLogger.w { "biometric unlock: no key could be created for the self-test" }
                return false
            }
            val sealed = sealImpl(selfTestTag, SELF_TEST_PLAINTEXT)
            if (sealed !is NativeOutcome.Success) {
                KLogger.w { "biometric unlock: the self-test key would not seal" }
                return false
            }
            val opened = openWithoutInteraction(selfTestTag, sealed.value)
            if (opened) {
                KLogger.e {
                    "biometric unlock: this build cannot enforce a biometric on Secure Enclave key " +
                        "use — a key created with biometryCurrentSet opened with no authentication. " +
                        "The access control is dropped by the keychain this process can reach, which " +
                        "needs a signed app with the entitlement to use the data-protection keychain. " +
                        "Biometric unlock stays off rather than becoming a prompt with nothing behind it."
                }
            }
            return !opened
        } finally {
            deleteKeyImpl(selfTestTag)
        }
    }

    /**
     * True when [blob] opened *without* any authentication happening.
     *
     * `setInteractionNotAllowed:` is what keeps this promptless: with it set, an operation that
     * would need the user cannot ask and fails instead. So a success here is not "the user
     * authenticated quickly", it is "nothing was required".
     */
    private fun openWithoutInteraction(tag: String, blob: ByteArray): Boolean = cfScope { scope ->
        val context = newLaContext() ?: return@cfScope false
        try {
            msgSendVoidBool(context, selSetInteractionNotAllowed, true)
            val query = scope.own(
                cfDict(
                    kSecClass to kSecClassKey,
                    kSecAttrApplicationTag to scope.own(cfData(tag.toByteArray(Charsets.UTF_8))),
                    kSecReturnRef to kCFBooleanTrue,
                    kSecUseDataProtectionKeychain to kCFBooleanTrue,
                    kSecUseAuthenticationContext to context,
                ),
            )
            val result = PointerByReference()
            if (sec.SecItemCopyMatching(query, result) != ERR_SEC_SUCCESS) return@cfScope false
            val privateKey = result.value?.let { scope.own(it) } ?: return@cfScope false
            val data = scope.own(cfData(blob))
            val error = PointerByReference()
            val opened = sec.SecKeyCreateDecryptedData(privateKey, eciesAlgorithm, data, error)
            error.value?.let { scope.own(it) }
            opened?.let { scope.own(it) } != null
        } finally {
            releaseLaContext(context)
        }
    }

    private fun biometryStatusImpl(): BiometryStatus = inAutoreleasePool {
        val context = newLaContext() ?: return@inAutoreleasePool BiometryStatus.Unavailable
        try {
            val errorOut = PointerByReference()
            if (msgSendBoolPolicyError(
                    context,
                    selCanEvaluatePolicyError,
                    LA_POLICY_BIOMETRICS,
                    errorOut,
                )
            ) {
                return@inAutoreleasePool BiometryStatus.Available
            }
            // The NSError out-param is autoreleased — the pool owns it, we must not release it.
            val error = errorOut.value ?: return@inAutoreleasePool BiometryStatus.Unavailable
            when (msgSendLong(error, selCode)) {
                LA_ERROR_BIOMETRY_NOT_ENROLLED -> BiometryStatus.NotEnrolled
                // `biometryNotAvailable` is not only "this Mac has no sensor" — a MacBook run
                // closed on an external display reports it too, and the two are indistinguishable
                // from here. Read as no-hardware, which hides the settings row: a sensorless Mac
                // gets no row it could never switch on, and a docked MacBook gets the row back on
                // opening the lid. Neither loses an enrolment; only the row goes away.
                LA_ERROR_BIOMETRY_NOT_AVAILABLE -> BiometryStatus.NoHardware
                else -> BiometryStatus.Unavailable
            }
        } finally {
            releaseLaContext(context)
        }
    }

    private fun biometryStateHashImpl(): ByteArray? = inAutoreleasePool {
        val context = newLaContext() ?: return@inAutoreleasePool null
        try {
            // evaluatedPolicyDomainState is only populated after a canEvaluatePolicy call; the
            // boolean result does not matter here, only the side effect.
            msgSendBoolPolicyError(context, selCanEvaluatePolicyError, LA_POLICY_BIOMETRICS, PointerByReference())
            // Autoreleased NSData; the bytes are copied out before the pool pops and it dies.
            val state = msgSendPointer(context, selEvaluatedPolicyDomainState) ?: return@inAutoreleasePool null
            val length = msgSendLong(state, selLength)
            if (length <= 0) return@inAutoreleasePool null
            val bytes = msgSendPointer(state, selBytes) ?: return@inAutoreleasePool null
            bytes.getByteArray(0, length.toInt())
        } finally {
            releaseLaContext(context)
        }
    }

    /** A fresh LAContext for exactly one operation — reuse would let authentication carry over. */
    private fun newLaContext(): Pointer? {
        val laContextClass = objcGetClass.invokePointer(arrayOf<Any>("LAContext")) ?: return null
        val allocated = msgSendPointer(laContextClass, selAlloc) ?: return null
        return msgSendPointer(allocated, selInit)
    }

    /** Invalidate before release, always: a context that outlives its operation is an auth cache. */
    private fun releaseLaContext(context: Pointer) {
        try {
            msgSendVoid(context, selInvalidate)
        } finally {
            msgSendVoid(context, selRelease)
        }
    }

    private companion object {
        /** Synthetic domain for failures that never reached (or never came back from) the OS. */
        const val JVM_DOMAIN = "ai.passman.jna"

        const val ERR_SEC_SUCCESS = 0

        /** No entitlement for the data-protection keychain, so nothing of ours is in it. */
        const val ERR_SEC_MISSING_ENTITLEMENT = -34018L

        /** Never an account's tag: the self-test must not be able to touch a real enrolment. */
        const val SELF_TEST_TAG = "ai.passman.biometric-unlock.self-test"
        val SELF_TEST_PLAINTEXT = "self-test".toByteArray()

        /** Enough to clear any tag a bug could realistically have duplicated into. */
        const val MAX_DELETE_PASSES = 16

        /** LAPolicyDeviceOwnerAuthenticationWithBiometrics. */
        const val LA_POLICY_BIOMETRICS = 1L

        /** LAError.biometryNotAvailable / .biometryNotEnrolled. */
        const val LA_ERROR_BIOMETRY_NOT_AVAILABLE = -6L
        const val LA_ERROR_BIOMETRY_NOT_ENROLLED = -7L

        /**
         * SecAccessControlCreateFlags: `.privateKeyUsage | .biometryCurrentSet`, the pair that
         * makes the key Enclave-usable and kills it when the enrolled fingerprint set changes.
         * Values confirmed on this hardware via Swift (`rawValue` prints 1073741824 and 8).
         */
        const val SEC_ACCESS_CONTROL_PRIVATE_KEY_USAGE = 1L shl 30
        const val SEC_ACCESS_CONTROL_BIOMETRY_CURRENT_SET = 1L shl 3
        const val ACL_FLAGS = SEC_ACCESS_CONTROL_PRIVATE_KEY_USAGE or SEC_ACCESS_CONTROL_BIOMETRY_CURRENT_SET

        /** kCFNumberSInt32Type. */
        const val K_CF_NUMBER_SINT32_TYPE = 3L

        /** kCFStringEncodingUTF8. */
        const val K_CF_STRING_ENCODING_UTF8 = 0x08000100

        const val EC_KEY_SIZE_BITS = 256

        val EMPTY_ARGS = emptyArray<Any>()
    }
}
