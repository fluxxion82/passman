package ai.passman.platform.prefs

import ai.passman.crypto.io.ArtifactDirectoryLock
import ai.passman.repo.DesktopPlatform
import ai.passman.repo.DesktopProfile
import ai.passman.logging.KLogger
import com.microsoft.credentialstorage.SecretStore
import com.microsoft.credentialstorage.StorageProvider
import com.microsoft.credentialstorage.model.StoredCredential
import com.russhwolf.settings.PreferencesSettings
import com.russhwolf.settings.Settings
import java.io.File
import java.io.OutputStream
import java.security.Key
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.prefs.NodeChangeListener
import java.util.prefs.PreferenceChangeEvent
import java.util.prefs.PreferenceChangeListener
import java.util.prefs.Preferences
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.asKotlinRandom

private const val MASTER_KEY_USER = "passman"

/** Plaintext by design: it must be readable, and skippable, without the master key. */
internal const val MIGRATION_MARKER = "__passman_migrated_from_flat_node__"

private const val MIGRATION_MARKER_VALUE = "1"

/** Stores that predate the per-store split; `biometric_unlock` and `biometry_state` postdate it. */
internal val LEGACY_FLAT_STORES = listOf(
    "user_info",
    "user_vault",
    "keystore",
    "pgp_prefs",
    "theme_prefs",
    "clipboard_prefs",
    "trusted_devices",
)

class DesktopEncryptionSettingsFactory(
    private val profile: DesktopProfile,
    /**
     * The platform's secure credential store, or `null` where there is none. Injectable so the
     * no-store path can be tested on a machine that has one.
     */
    private val credentialStorage: () -> SecretStore<StoredCredential>? = {
        StorageProvider.getCredentialStorage(true, StorageProvider.SecureOption.REQUIRED)
    },
    /** The profile's legacy node and parent of the per-store nodes. */
    private val rootNode: () -> Preferences = { Preferences.userRoot().node(profile.encryptedNodeName) },
    /** The profile directory that contains the migration lock. */
    private val profileDirectory: () -> File = { File(DesktopPlatform(profile).getLocalPath()) },
) : EncryptionSettingsFactory {
    override fun createEncrypted(name: String): Settings {
        val masterKey = loadOrCreateMasterKey()
        // Each named store gets its own child node. Previously `name` was ignored and every
        // store (user_info, user_vault, keystore, pgp_prefs, trusted_devices) shared one node,
        // so `clear()` on any store (e.g. the vault's clearKeys() at logout) wiped the login
        // credentials and trusted-device list too, locking the user out of their own vault.
        val safeName = name.replace(Regex("[^A-Za-z0-9_.-]"), "_")
        val legacy = rootNode()
        migrateLegacyFlatNode(legacy, migrationLockDirectory())
        return encryptedSettings(masterKey, legacy.node(safeName))
    }

    private fun migrationLockDirectory() = File(profileDirectory(), "prefs")

    @OptIn(ExperimentalEncodingApi::class)
    private fun loadOrCreateMasterKey(): Key {
        // `null` means the system exposes no secure store — a Linux session with no keyring or no
        // D-Bus, typically. There is nowhere safe to keep the key that protects the preferences, so
        // this refuses rather than inventing somewhere; it used to dereference the null and hand the
        // user a NullPointerException out of a password manager.
        val credentialStorage = credentialStorage() ?: error(
            "no secure credential store is available on this system, so the master key protecting " +
                "your encrypted preferences cannot be stored. On Linux this usually means no " +
                "keyring service (gnome-keyring / KWallet via libsecret) is running for this session.",
        )
        val storedMasterKey = credentialStorage.get(profile.masterKeyName)?.password
        return if (storedMasterKey == null) {
            // Explicit 256-bit; the JCE default for "AES" is 128 (Android side already uses 256).
            val secretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            val keyChars = Base64.encode(secretKey.encoded)
            KLogger.d { "DesktopEncryptionSettingsFactory: generating new master key (${profile.masterKeyName})" }
            credentialStorage.add(profile.masterKeyName, StoredCredential(MASTER_KEY_USER, keyChars.toCharArray()))
            secretKey
        } else {
            val decodedKey = Base64.decode(storedMasterKey.concatToString())
            SecretKeySpec(decodedKey, 0, decodedKey.size, "AES")
        }
    }
}

/** Imports the flat prefs into every allowlisted store, once ever, under a lock two instances share. */
internal fun migrateLegacyFlatNode(legacy: Preferences, lockDirectory: File) {
    if (runCatching { legacy.get(MIGRATION_MARKER, null) }.getOrNull() != null) return
    runCatching {
        ArtifactDirectoryLock.withLock(lockDirectory) {
            legacy.sync()
            if (legacy.get(MIGRATION_MARKER, null) != null) return@withLock
            val legacyKeys = legacy.keys().filterNot { it == MIGRATION_MARKER }
            if (legacyKeys.isNotEmpty()) {
                for (store in LEGACY_FLAT_STORES) migrateStore(legacy, legacy.node(store), legacyKeys)
            }
            legacy.put(MIGRATION_MARKER, MIGRATION_MARKER_VALUE)
            legacy.flush()
        }
    }.onFailure {
        if (it is InterruptedException) throw it
        KLogger.e(it) { "DesktopEncryptionSettingsFactory: legacy prefs migration failed" }
    }
}

/** Fills only what this store lacks; its marker, not an empty node, is the completeness test. */
private fun migrateStore(legacy: Preferences, target: Preferences, legacyKeys: List<String>) {
    if (target.get(MIGRATION_MARKER, null) != null) return
    for (key in legacyKeys) {
        if (target.get(key, null) == null) legacy.get(key, null)?.let { target.put(key, it) }
    }
    target.put(MIGRATION_MARKER, MIGRATION_MARKER_VALUE)
    target.flush()
}

internal class EncryptedPreferences(
    private val secretKey: Key,
    private val delegate: Preferences,
    javaRandom: SecureRandom = SecureRandom(),
) : Preferences() {
    private companion object {
        const val AES_GCM_NOPADDING = "AES/GCM/NoPadding"
        const val IV_SIZE_BYTES = 12
        const val HMAC_SHA256 = "HmacSHA256"

        /** Marks a key stored as a digest rather than as ciphertext. */
        const val DIGEST_MARKER = "#h#"
        const val TAG_LENGTH_BIT = 128

        /**
         * `java.util.prefs` refuses any value over 8192 chars (`AbstractPreferences.MAX_VALUE_LENGTH`),
         * and the trusted-device list is one encrypted value that crosses that line at two
         * post-quantum pairings. Encrypted payloads longer than this are therefore split across
         * `<key>#0..#n-1` entries, with the main key holding a `chunks:<n>` marker. The marker can
         * never collide with real data: every stored value is otherwise base64, which has no ':'.
         * Values at or under the limit keep the old single-entry shape, so pre-chunking installs
         * read back unchanged. Kept well under 8192 for headroom, not correctness.
         */
        const val CHUNK_LIMIT = 6000
        const val CHUNK_MARKER = "chunks:"

        /** Backstop when parsing a marker: a corrupt count must not drive an unbounded read loop. */
        const val MAX_CHUNKS = 10_000
    }

    private val random = javaRandom.asKotlinRandom()

    @OptIn(ExperimentalEncodingApi::class)
    private fun decryptWithIV(encryptedData: String?, ivSize: Int = IV_SIZE_BYTES): String? = encryptedData?.let {
        val rawData = Base64.decode(it)
        val iv = rawData.copyOfRange(0, ivSize)
        val encryptedValue = rawData.copyOfRange(ivSize, rawData.size)
        val cipher = Cipher.getInstance(AES_GCM_NOPADDING).apply {
            init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(TAG_LENGTH_BIT, iv))
        }
        cipher.doFinal(encryptedValue).decodeToString()
    }

    @OptIn(ExperimentalEncodingApi::class)
    private fun encryptWithIV(value: String?, iv: ByteArray = random.nextBytes(IV_SIZE_BYTES)): String? = value?.let {
        val cipher = Cipher.getInstance(AES_GCM_NOPADDING)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(TAG_LENGTH_BIT, iv))
        val encryptedValue = cipher.doFinal(it.toByteArray())
        Base64.encode(iv + encryptedValue)
    }

    /**
     * The stored form of a preference *key*.
     *
     * Normally the key encrypted under a deterministic IV, so the same name always lands on the
     * same entry and lookups work by re-encrypting. But `java.util.prefs` caps a key at
     * [Preferences.MAX_KEY_LENGTH] characters and throws otherwise, and this encoding *grows* the
     * name: `Base64(12-byte IV + name + 16-byte tag)` leaves room for only 32 characters of
     * original key. Past that every write threw `IllegalArgumentException` — a store whose keys
     * carry a username or a device id crosses that line on ordinary input, and the failure looks
     * nothing like "the name was too long".
     *
     * So an over-long key falls back to a fixed-length keyed digest. Keyed, not a bare hash,
     * because the point of encrypting names at all is that the file must not reveal which accounts
     * exist: an unkeyed digest of `wrapped_<username>` can be confirmed by guessing the username,
     * which is exactly what the encryption was hiding. HMAC under the same master key leaks no
     * more than the ciphertext form does.
     *
     * Only the over-long keys change shape, so every entry written before this existed keeps its
     * exact previous name and no migration is needed. The trade is that a digested key cannot be
     * read back — see [keys].
     */
    private fun encryptWithHashedIV(value: String?): String? {
        val iv = value?.let { deterministicIv(it) } ?: return null
        val encrypted = encryptWithIV(value, iv) ?: return null
        return if (encrypted.length <= Preferences.MAX_KEY_LENGTH) encrypted else digestedKey(value)
    }

    /**
     * A fixed-length stand-in for a key too long to store encrypted.
     *
     * [DIGEST_MARKER] keeps the two forms apart by construction rather than by argument: a short
     * key's ciphertext could in principle be the same length as a digest, and a prefix costs three
     * characters out of the [Preferences.MAX_KEY_LENGTH] budget to remove the question entirely.
     */
    private fun digestedKey(value: String): String {
        val material = requireNotNull(secretKey.encoded) { "the master key exposes no bytes to derive from" }
        val mac = Mac.getInstance(HMAC_SHA256).apply { init(SecretKeySpec(material, HMAC_SHA256)) }
        return DIGEST_MARKER + Base64.encode(mac.doFinal("$DIGEST_MARKER$value".toByteArray()))
    }

    private fun deterministicIv(value: String): ByteArray {
        // SHA-256 of the value, truncated to IV_SIZE_BYTES. Always exactly IV_SIZE_BYTES bytes
        // regardless of input length, and deterministic so the same key always produces the same
        // ciphertext (lets us look up entries by re-encrypting the key).
        val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray())
        return digest.copyOfRange(0, IV_SIZE_BYTES)
    }

    private fun putEncrypted(key: String?, value: String?) {
        val encoded = encryptWithIV(value)
        val staleChunks = chunkCount(delegate.get(encryptWithHashedIV(key), null))
        if (encoded == null || encoded.length <= CHUNK_LIMIT) {
            delegate.put(encryptWithHashedIV(key), encoded)
            dropChunks(key, from = 0, until = staleChunks)
            return
        }
        // Chunks first, marker last: a reader that interleaves sees the old value until the
        // marker flips, never a half-written new one. Stale tail entries from a previously
        // larger value go last for the same reason.
        val chunks = encoded.chunked(CHUNK_LIMIT)
        chunks.forEachIndexed { index, chunk ->
            delegate.put(encryptWithHashedIV(chunkKey(key, index)), chunk)
        }
        delegate.put(encryptWithHashedIV(key), CHUNK_MARKER + chunks.size)
        dropChunks(key, from = chunks.size, until = staleChunks)
    }

    private fun getDecrypted(key: String?): String? {
        val raw = delegate.get(encryptWithHashedIV(key), null) ?: return null
        val chunks = chunkCount(raw)
        if (chunks == 0) return decryptWithIV(raw)
        val encoded = buildString {
            for (index in 0 until chunks) {
                // A missing chunk means a torn write; absent beats feeding GCM a truncated blob.
                append(delegate.get(encryptWithHashedIV(chunkKey(key, index)), null) ?: return null)
            }
        }
        return decryptWithIV(encoded)
    }

    /** `<key>#<index>` stays short enough that its encrypted form fits the 80-char prefs key cap. */
    private fun chunkKey(key: String?, index: Int) = "$key#$index"

    private fun chunkCount(raw: String?): Int {
        if (raw == null || !raw.startsWith(CHUNK_MARKER)) return 0
        return raw.removePrefix(CHUNK_MARKER).toIntOrNull()?.coerceIn(0, MAX_CHUNKS) ?: 0
    }

    private fun dropChunks(key: String?, from: Int, until: Int) {
        for (index in from until until) {
            delegate.remove(encryptWithHashedIV(chunkKey(key, index)))
        }
    }

    override fun toString() = "EncryptedPreferences"
    override fun put(p0: String?, p1: String?) = putEncrypted(p0, p1)
    override fun get(p0: String?, p1: String?): String? = getDecrypted(p0) ?: p1
    override fun remove(p0: String?) {
        dropChunks(p0, from = 0, until = chunkCount(delegate.get(encryptWithHashedIV(p0), null)))
        delegate.remove(encryptWithHashedIV(p0))
    }
    override fun clear() {
        for (name in delegate.keys()) {
            if (name != MIGRATION_MARKER) delegate.remove(name)
        }
    }
    override fun putInt(p0: String?, p1: Int) = put(p0, p1.toString())
    override fun getInt(p0: String?, p1: Int): Int = get(p0, null)?.toInt() ?: p1
    override fun putLong(p0: String?, p1: Long) = put(p0, p1.toString())
    override fun getLong(p0: String?, p1: Long): Long = get(p0, null)?.toLong() ?: p1
    override fun putBoolean(p0: String?, p1: Boolean) = put(p0, p1.toString())
    override fun getBoolean(p0: String?, p1: Boolean): Boolean = get(p0, p1.toString()).toBoolean()
    override fun putFloat(p0: String?, p1: Float) = put(p0, p1.toString())
    override fun getFloat(p0: String?, p1: Float): Float = get(p0, null)?.toFloat() ?: p1
    override fun putDouble(p0: String?, p1: Double) = put(p0, p1.toString())
    override fun getDouble(p0: String?, p1: Double): Double = get(p0, null)?.toDouble() ?: p1
    override fun putByteArray(p0: String?, p1: ByteArray?) = put(p0, p1.toString())
    override fun getByteArray(p0: String?, p1: ByteArray?): ByteArray? = get(p0, null)?.toByteArray() ?: p1
    /**
     * The decryptable key names, with null for any stored in the digested form.
     *
     * A digest does not invert, so those names cannot be recovered here — which is exactly why no
     * *read* may be built on this. [EncryptedPreferencesSettings] exists because the stock adapter
     * was: it answered `getStringOrNull` by testing membership in this list, so a digested entry
     * read back as absent however well it had been written.
     *
     * Tolerating the undecryptable rather than throwing keeps one long key from breaking an
     * enumeration of all the others.
     */
    override fun keys(): Array<String?> = delegate.keys()
        .filterNot { it == MIGRATION_MARKER }
        .map { runCatching { decryptWithIV(it) }.getOrNull() }
        .toTypedArray()
    override fun childrenNames(): Array<String> = delegate.childrenNames()
    override fun parent(): Preferences = delegate.parent()
    override fun node(p0: String?): Preferences = delegate.node(p0)
    override fun nodeExists(p0: String?): Boolean = delegate.nodeExists(p0)
    override fun removeNode() = delegate.removeNode()
    override fun name(): String = delegate.name()
    override fun absolutePath(): String = delegate.absolutePath()
    override fun isUserNode(): Boolean = delegate.isUserNode
    override fun flush() = delegate.flush()
    override fun sync() = delegate.sync()

    private val preferenceChangeListeners = mutableMapOf<PreferenceChangeListener, PreferenceChangeListener>()
    override fun addPreferenceChangeListener(p0: PreferenceChangeListener?) {
        p0?.let {
            val listener = PreferenceChangeListener { event ->
                val decryptedKey = decryptWithIV(event.key)
                val decryptedNewValue = decryptWithIV(event.newValue)
                p0.preferenceChange(PreferenceChangeEvent(this, decryptedKey, decryptedNewValue))
            }
            preferenceChangeListeners[it] = listener
            delegate.addPreferenceChangeListener(listener)
        }
    }

    override fun removePreferenceChangeListener(p0: PreferenceChangeListener?) {
        p0?.let {
            val listener = preferenceChangeListeners.remove(p0)
            listener?.let { delegate.removePreferenceChangeListener(it) }
        }
    }

    override fun addNodeChangeListener(p0: NodeChangeListener?) = delegate.addNodeChangeListener(p0)
    override fun removeNodeChangeListener(p0: NodeChangeListener?) = delegate.removeNodeChangeListener(p0)
    override fun exportNode(p0: OutputStream?) = delegate.exportNode(p0)
    override fun exportSubtree(p0: OutputStream?) = delegate.exportSubtree(p0)
}

/**
 * [Settings] over [EncryptedPreferences] that looks an entry up by name.
 *
 * `PreferencesSettings` answers every `get*OrNull` and `hasKey` with `key in delegate.keys()`,
 * which over an encrypted store means decrypting every key name in the node on every read. That is
 * wasteful, and over a store that can hold a *digested* name it is wrong: such a name does not
 * decrypt, so it can never appear in that list and the entry reads back as absent no matter what
 * was written. Desktop biometric unlock enrolled successfully and then reported itself invalidated
 * at the next logout for precisely this reason — the recorded biometric state was written, and
 * unreadable.
 *
 * Reading by name is also what the underlying store already does well: [EncryptedPreferences.get]
 * re-derives the stored name from the key it is given.
 *
 * `keys` and `size` still enumerate, because that is what they mean. They cannot see digested
 * entries; nothing addresses this store that way, and anything needing it needs an index of its
 * own rather than this.
 */
/**
 * The one place an encrypted store is assembled.
 *
 * Production reaches it through [DesktopEncryptionSettingsFactory.createEncrypted], which needs the
 * platform credential store and so cannot run in a unit test; the tests reach it directly with a
 * key of their own. Without a shared seam the two could drift — the tests passing against the right
 * adapter while the app built the wrong one, which is exactly the failure that shipped.
 */
internal fun encryptedSettings(masterKey: Key, node: Preferences): Settings =
    EncryptedPreferencesSettings(EncryptedPreferences(masterKey, node))

internal class EncryptedPreferencesSettings(
    private val prefs: Preferences,
) : FlushableSettings, Settings by PreferencesSettings(prefs) {

    override fun flush() = prefs.flush()

    override val keys: Set<String> get() = prefs.keys().filterNotNull().toSet()
    override val size: Int get() = prefs.keys().size

    override fun hasKey(key: String): Boolean = prefs.get(key, null) != null

    override fun getStringOrNull(key: String): String? = prefs.get(key, null)

    // Each mirrors the conversion its non-null counterpart in [EncryptedPreferences] performs, so
    // a value round-trips the same way whichever accessor reads it.
    override fun getIntOrNull(key: String): Int? = prefs.get(key, null)?.toIntOrNull()

    override fun getLongOrNull(key: String): Long? = prefs.get(key, null)?.toLongOrNull()

    override fun getFloatOrNull(key: String): Float? = prefs.get(key, null)?.toFloatOrNull()

    override fun getDoubleOrNull(key: String): Double? = prefs.get(key, null)?.toDoubleOrNull()

    override fun getBooleanOrNull(key: String): Boolean? = prefs.get(key, null)?.toBoolean()
}
