package ai.passman.platform.storage

enum class VaultCopy { V2, LegacyRsa, Unreadable }

/**
 * At-rest storage for one account's encrypted vault database.
 *
 * Every method here guards the single file whose loss is the product's worst outcome, so the
 * contract is written in terms of what must survive rather than what must happen.
 */
interface PasswordDatabaseStorage {
    fun exists(username: String): Boolean
    fun create(username: String, initialEncryptedBytes: ByteArray)
    fun read(username: String): ByteArray
    fun write(username: String, encryptedBytes: ByteArray)

    /**
     * Remove [username]'s vault file.
     *
     * Exists for exactly one caller: signup rollback, removing a database the same signup just
     * [create]d so a retry does not read "account exists" off the debris. It must never run against
     * a vault this flow did not create. The write-generation backup and any pre-migration copy are
     * left alone — a freshly created account has neither, and for anything older this method is the
     * wrong tool.
     */
    fun delete(username: String)

    /** Return the filename for these exact bytes, or null when an older V2 copy was kept. */
    fun retainPreMigration(username: String, ciphertext: ByteArray, copy: VaultCopy = VaultCopy.V2): String?

    /** Return null without running the block if cross-process exclusion is unavailable. */
    fun <T> withExclusiveLock(block: () -> T): T?

    /** Refuse a busy lock. If locking is unavailable, staging may use the process monitor alone. */
    fun <T> withStagingLock(block: () -> T): T? = withExclusiveLock(block)

    /**
     * Replace [username]'s vault with [replacement], but only while it still holds exactly [expected].
     *
     * The compare and the write must be one indivisible operation **with respect to every writer that
     * can reach the same vault**, which on desktop can still include a second instance of the app —
     * `InstanceLock` refuses one up front, but steps aside on a filesystem that cannot lock rather
     * than making the app unlaunchable. In-process synchronisation alone is therefore not enough and
     * an implementation owes this an inter-process guarantee as well (see `JvmPasswordDatabaseStorage`,
     * which takes an advisory `FileLock` and says what happens when the filesystem refuses one).
     *
     * Why it has to be indivisible: every publish in `LocalPasswordRepository` is a
     * read-modify-write spanning a decrypt, a re-encrypt and two disk round trips, and another save
     * can easily land in the middle of it. The loser would otherwise publish the entry list it read
     * *before* that save and silently discard whatever the user had just typed — on the first session
     * after an update, which is precisely when they are most likely to be typing. A conditional
     * replace makes the losing writer notice instead.
     *
     * "Indivisible" is a promise about exclusion, not only about comparison: an implementation that
     * finds itself unable to exclude a concurrent writer should report that rather than compare
     * anyway and publish.
     *
     * **One degradation is permitted, and only one.** An implementation whose exclusion mechanism is
     * *unavailable* — not merely busy — may proceed with whatever exclusion it has and return `true`.
     * Refusing there would not protect anything a retry could recover: nothing would ever succeed
     * again on that filesystem, and an account that cannot save is a worse outcome than one that
     * saves without a guarantee it was never able to offer. A *busy* mechanism is the opposite case
     * and must refuse, because trying again is exactly what fixes it.
     *
     * `false` has **two** causes, and they want opposite responses. Either the vault genuinely changed
     * underneath — in which case the caller's bytes were computed from a stale read and retrying with
     * *the same bytes* would republish that stale work — or the exclusion mechanism was busy, in
     * which case nothing changed and retrying with the same bytes is exactly right. Callers that recompute from a fresh read (the
     * `mutateVault` shape) are correct for both. The one caller that legitimately retries verbatim is
     * the migration rollback, whose bytes are a fixed known-good copy rather than a computed result.
     *
     * With [rotateBackup] disabled, require a file lock and leave the backup alone.
     * @return true only when the replacement was published.
     */
    fun replaceIfUnchanged(
        username: String,
        expected: ByteArray,
        replacement: ByteArray,
        rotateBackup: Boolean = true,
    ): Boolean
}
