package ai.passman.platform.transfer

import ai.passman.crypto.io.ArtifactDirectoryLock
import ai.passman.crypto.io.DurableFiles
import ai.passman.keystore.KeystoreClient
import ai.passman.logging.KLogger
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.UncheckedIOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.FileAlreadyExistsException
import java.nio.file.FileVisitOption.FOLLOW_LINKS
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.ZipEntry
import java.util.zip.ZipException
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively

object DirectoryBundler {
    const val HYBRID_KEY_FILE_NAME = "hybrid.key"
    const val ML_DSA_KEY_FILE_NAME = "mldsa.key"

    /**
     * The device keyring. It wraps this device's master key, from which the identity-store password
     * and every key-file key are derived, so it is device identity in the strictest sense — bundling
     * it would hand a peer the ability to open this device's `.pfx` and key files, and unbundling a
     * peer's copy would replace the local master key and orphan everything sealed under it.
     *
     * Declared here rather than in `KeyringStore` so the exclusion can never drift from the filename:
     * the store imports this constant.
     */
    const val KEYRING_FILE_NAME = "keyring.pmk"

    /**
     * The pending keyring generation a password change stages before it commits the new credential.
     *
     * It holds the *same* device master key as [KEYRING_FILE_NAME], just wrapped under a different
     * password, so every reason the live keyring is excluded applies to it unchanged — and one more:
     * a peer's staged generation unbundled over this device's would be promoted by the next login and
     * would replace the live keyring with a master key from another machine.
     */
    const val KEYRING_STAGED_FILE_NAME = "$KEYRING_FILE_NAME.next"

    /**
     * The keyring-sealed record that lets a signed-in app open the portable-recovery P12 — the
     * recovery password (a BIP39 phrase) plus the pin of the certificate it belongs to, sealed under
     * this device's master key (`KeyFileEnvelope`, purpose `RECOVERY_PASSWORD`).
     *
     * Device-sealed means a peer's copy is ciphertext the receiving keyring can never open, so
     * unbundling one over the local record does not corrupt anything visibly — it silently replaces
     * the receiver's working recovery record with an unopenable one, and the breakage surfaces only
     * at the worst possible time, when the user actually needs their recovery phrase. Outbound it is
     * sealed and therefore not a leak, but it is meaningless to every other device, and both
     * directions have to filter it for the same reason the keyring itself is filtered.
     *
     * Declared here rather than in `JvmPortableVaultRecovery` for the same reason as
     * [KEYRING_FILE_NAME]: the writer imports this constant, so the exclusion can never drift from
     * the filename.
     */
    const val PORTABLE_RECOVERY_RECORD_FILE_NAME = "portable-recovery.pmk"

    /**
     * The pre-upgrade recovery P12 the phrase upgrade keeps while it swaps the replacement in, and
     * deliberately strands when both the swap and the restore fail — the same crash-debris shape as
     * the identity-store backup, for the same reason. Outbound it is a complete (password-encrypted)
     * copy of this device's recovery private key sitting in a sync source; inbound is worse than
     * debris, because the legacy-open path in `JvmPortableVaultRecovery.open` will try to *restore*
     * whatever sits at this name over the live P12.
     */
    const val PORTABLE_RECOVERY_BACKUP_FILE_NAME = "portable-recovery.previous"

    /**
     * The portable-recovery P12 and its exported certificate, `<user>.recovery.p12` /
     * `<user>.recovery.crt`. Each device generates its own recovery keypair, so neither file means
     * anything on another machine: a foreign P12 fails the local record's certificate pin (and its
     * password), and on a device that has not created recovery material yet the mere presence of
     * either file wedges creation permanently — `JvmPortableVaultRecovery.create` refuses to run
     * while one exists, because a partial set is indistinguishable from a half-destroyed one.
     * The P12 is also the sender's recovery private key, which has no business on the wire even
     * encrypted. `JvmPortableVaultRecovery` builds its filenames from these functions, so the writer
     * and the filter cannot drift apart.
     */
    fun portableRecoveryP12Name(userName: String): String = "$userName.recovery.p12"

    fun portableRecoveryCertificateName(userName: String): String = "$userName.recovery.crt"

    /**
     * Publishing temp files are filtered by pattern, in both directions, on top of [syncExclusions].
     *
     * Every durable writer under `keystore/<user>/` — `KeyringStore.writeDurably`, and the key
     * managers — creates its temp file *inside* the directory it is publishing into, because the
     * rename that follows has to stay within one filesystem. `keystore/<user>/` is exactly the
     * directory this object bundles, so a power cut between the write and the rename leaves a temp
     * behind holding key-bearing bytes, and the next sync would ship it to a paired peer.
     *
     * [syncExclusions] cannot catch it: those entries are exact basenames, and a temp name carries a
     * random infix (`keyring.pmk.5481093.tmp`). Hence a suffix rule rather than another constant. A
     * `.tmp` file is by construction the residue of an interrupted write and is never worth syncing,
     * so filtering the whole suffix costs nothing.
     */
    const val TEMP_FILE_SUFFIX = ".tmp"

    /**
     * Every file an identity-store commit can leave in `keystore/<user>/`, and nothing else may.
     *
     * `JvmKeyStoreClient.commitIdentityStore` writes into the directory this object bundles, and it
     * creates exactly three kinds of file besides the store itself:
     *
     * 1. `<user>.pfx.<random>[TEMP_FILE_SUFFIX]` — the replacement, before it is proved good. Caught
     *    by the [TEMP_FILE_SUFFIX] rule, which exists precisely because the random infix makes an
     *    exact-basename set useless against it.
     * 2. `<user>.pfx[KeystoreClient.IDENTITY_STORE_BACKUP_SUFFIX]` — the recovery copy, kept while the
     *    replacement is swapped in and stranded on purpose when both the swap and the restore fail.
     *    Caught by the exact entry below.
     * 3. `<user>.pfx[KeystoreClient.IDENTITY_STORE_LOCK_SUFFIX]` — the advisory lock a commit and a
     *    backup recovery meet on, created empty on the first commit and deliberately never deleted
     *    (unlinking a lock file another process holds open leaves the two of them locking different
     *    inodes, which is no lock at all). Caught by the exact entry below.
     *
     * That is the complete list, which is the only reason exact names plus one suffix rule are a proof
     * rather than a hope. The backup used to be `<user>.pfx.<random>.bak` and matched neither rule: a
     * single interrupted commit left a **complete, openable copy of the device's RSA identity** beside
     * the store, and the next keystore sync put it on the wire. Making the name deterministic is what
     * makes the exclusion expressible at all. The lock file holds no bytes, so it is debris rather
     * than a leak — but a list with one member missing is not a list anybody can check the writer
     * against, which is the property this whole set is here for.
     *
     * The constants are imported from `data:keystore` rather than declared here — the dependency runs
     * that way — so the writer and the filter cannot drift apart.
     */
    private fun identityStoreBackupName(userName: String): String =
        KeystoreClient.identityStoreBackupName(KeystoreClient.identityStoreName(userName))

    private fun identityStoreLockName(userName: String): String =
        KeystoreClient.identityStoreLockName(KeystoreClient.identityStoreName(userName))

    fun syncExclusions(userName: String): Set<String> = setOf(
        KeystoreClient.identityStoreName(userName),
        identityStoreBackupName(userName),
        identityStoreLockName(userName),
        HYBRID_KEY_FILE_NAME,
        ML_DSA_KEY_FILE_NAME,
        KEYRING_FILE_NAME,
        KEYRING_STAGED_FILE_NAME,
        PORTABLE_RECOVERY_RECORD_FILE_NAME,
        PORTABLE_RECOVERY_BACKUP_FILE_NAME,
        portableRecoveryP12Name(userName),
        portableRecoveryCertificateName(userName),
    )

    /**
     * Zips every file under [sourceDir] that [exclusionsFor] does not exclude. Use the exclusion list
     * to keep device-identity files (the user's login keystore `${userName}.pfx`, the device keyring,
     * the PQ key files, the portable-recovery material) out of the wire bundle — syncing those would
     * clobber the peer's own identity and break decryption of its existing data.
     *
     * Matching is by name, by resolved path AND by the filesystem's own identity for the file, not by
     * basename alone: a name comparison missed case and Unicode form on APFS and NTFS, path syntax in
     * a username, and a hard link entirely. See [exclusionsFor].
     */
    fun bundle(sourceDir: File, excludeBaseNames: Set<String> = emptySet()): ByteArray {
        // Rejected BEFORE the lock, and then locked unconditionally. Reading is a critical section
        // for the same reason writing is: the PGP writers rewrite a live ring with a truncating
        // FileOutputStream, so a bundle built while one is in flight reads a PREFIX and ships it, and
        // the peer installs the truncated ring as live.
        //
        // The check is here rather than only inside [bundleLocked] because taking the lock creates
        // the lock file and its parent hierarchy, and doing that for a path that is not a directory
        // strews artifacts around for what is really a caller error.
        //
        // It must not, however, become "if it is not a directory, bundle it unlocked" — that reads
        // as harmless and is not. A source absent at this line can be created and locked by a
        // concurrent unbundle before [bundleLocked]'s own `require` runs, which would then pass and
        // walk the tree with no lock held, reading exactly the half-installed files the lock exists
        // to hide. Refusing outright leaves no such branch.
        require(sourceDir.isDirectory) { "not a directory: $sourceDir" }
        return withDestinationLock(sourceDir) { bundleLocked(sourceDir, excludeBaseNames) }
    }

    /** The caller must hold the source directory's artifact lock throughout the walk. */
    internal fun bundleLocked(
        sourceDir: File,
        excludeBaseNames: Set<String>,
        onVisit: (Path, IOException?) -> Unit = { _, _ -> },
    ): ByteArray {
        require(sourceDir.isDirectory) { "not a directory: $sourceDir" }
        // Both checks, and the union is deliberate. The resolved comparison is the stronger one and
        // catches everything a name comparison cannot; the name comparison is kept because dropping
        // it could only ever *weaken* the filter on a platform where canonicalisation does not fold
        // the way that platform's filesystem does. Refusing a file twice costs nothing; shipping a
        // private key once is unrecoverable.
        val exclusions = exclusionsFor(sourceDir, excludeBaseNames)
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            val root = sourceDir.toPath()
            val visitor = object : SimpleFileVisitor<Path>() {
                override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                    onVisit(file, exc)
                    // The keyring writer renames its publishing temp without taking our lock, so an
                    // excluded file may be gone by now. Any other failure could hide eligible keys.
                    val vanished = exc is NoSuchFileException && file != root
                    if (vanished && exclusions.excludesName(file.fileName.toString())) return FileVisitResult.CONTINUE
                    throw exc
                }

                override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                    onVisit(file, null)
                    val candidate = file.toFile()
                    if (exclusions.excludes(candidate)) return FileVisitResult.CONTINUE
                    // FOLLOW_LINKS can fall back to the link's own attributes when its target
                    // cannot be read. Only a dangling link is safe to skip.
                    if (attrs.isSymbolicLink && !Files.notExists(file)) {
                        throw IOException("Cannot read bundle source link target: $file")
                    }
                    if (attrs.isRegularFile) {
                        val entryName = candidate.relativeTo(sourceDir).invariantSeparatorsPath
                        zip.putNextEntry(ZipEntry(entryName))
                        candidate.inputStream().use { it.copyTo(zip) }
                        zip.closeEntry()
                    }
                    return FileVisitResult.CONTINUE
                }
            }
            Files.walkFileTree(root, setOf(FOLLOW_LINKS), Int.MAX_VALUE, visitor)
        }
        return out.toByteArray()
    }

    internal fun walkFiles(directory: File, visit: (File) -> Unit) {
        try {
            Files.walk(directory.toPath(), FOLLOW_LINKS).use { paths ->
                for (path in paths.iterator()) {
                    // A directory can be listable while its children's attributes are inaccessible.
                    // File.isFile silently drops those entries. Only a dangling link may be missing.
                    val attributes = try {
                        Files.readAttributes(path, BasicFileAttributes::class.java)
                    } catch (missing: NoSuchFileException) {
                        if (Files.isSymbolicLink(path)) continue
                        throw missing
                    }
                    if (attributes.isRegularFile) visit(path.toFile())
                }
            }
        } catch (failure: UncheckedIOException) {
            throw failure.cause ?: failure
        }
    }

    /**
     * Unzips into [destDir]. Entries whose basename matches an entry in [excludeBaseNames], or ends
     * in [TEMP_FILE_SUFFIX], are skipped - belt-and-suspenders defense in case a hostile / older peer
     * didn't filter on push.
     *
     * The basename is compared as the destination filesystem will resolve it, not as the zip spells
     * it: the filesystems desktop ships to — APFS and NTFS in their default configurations — are
     * case-insensitive, so `Alice.recovery.p12` opens the very file `alice.recovery.p12` names, and
     * NTFS additionally strips trailing dots and spaces at open, folding `alice.pfx.` onto
     * `alice.pfx`. An exact match would let a hostile or case-mangled entry walk straight through
     * the exclusion set onto the excluded file, so both sides of the comparison are lowercased and
     * the entry's basename is trimmed of trailing `.` and ` ` first. [bundle] stays exact: its names
     * are generated locally from the same username the exclusions are, never by a peer.
     *
     * DoS-hardened: caps the entry count ([maxEntries]) and the total uncompressed bytes
     * ([maxTotalBytes], zip-bomb defense), and confines every write to [destDir] by canonical path
     * (traversal / symlink-escape defense). Exceeding a cap throws [BundleTooLargeException]; the
     * caller treats a failed unbundle as a rejected push.
     */
    fun unbundle(
        bundleBytes: ByteArray,
        destDir: File,
        excludeBaseNames: Set<String> = emptySet(),
        maxEntries: Int = 1_024,
        maxTotalBytes: Long = 50L * 1024 * 1024,
    ) = withDestinationLock(destDir) {
        unbundleLocked(bundleBytes, destDir, excludeBaseNames, maxEntries, maxTotalBytes)
    }

    /**
     * Serialises everything that writes [destDir], which is more than this object.
     *
     * Two unbundles into one directory are reachable on their own: two peers pushing the same
     * artifact at once (the receive server registers plain Ktor routes and serialises nothing), or
     * a peer's push overlapping a locally started pull. Without exclusion, cleanup could mistake
     * another extraction in progress for an interrupted one.
     *
     * But the writers that matter most are outside this file. [preserveDisplaced] renames the live
     * artifact away and the caller then renames the inbound version in, and a foreground key edit
     * landing between those two steps used to be overwritten having never been preserved. Closing
     * that needed a lock the *writers* could take too, and they live in modules below this one —
     * hence [ArtifactDirectoryLock], beside `DurableFiles` in `data:crypto`, which every writer can
     * already see. This function delegates rather than keeping a second registry: two maps keyed on
     * the same directory would be worse than none, because each would look like exclusion while
     * ordering nothing against the other.
     *
     * A plain lock rather than a Mutex because this function is not suspending and every caller is
     * already on an IO dispatcher doing blocking file work.
     *
     * @throws ai.passman.crypto.io.ArtifactDirectoryBusyException if the lock cannot be had inside
     *   its budget. Thrown before [body] runs, so a rejected push or a failed key write leaves
     *   every file exactly as it was.
     */
    private fun <T> withDestinationLock(destDir: File, body: () -> T): T =
        ArtifactDirectoryLock.withLock(destDir, body)

    /** The caller must hold the destination lock through cleanup, extraction and promotion. */
    internal fun unbundleLocked(
        bundleBytes: ByteArray,
        destDir: File,
        excludeBaseNames: Set<String>,
        maxEntries: Int,
        maxTotalBytes: Long,
        force: (FileOutputStream) -> Unit = { it.fd.sync() },
        replace: (File, File) -> Unit = DurableFiles::replace,
    ) {
        val expected = expectedEntryCount(bundleBytes)
        if (expected == 0) return

        // Writing straight to the destination left earlier entries committed and the current one
        // truncated when a bundle failed partway through. The key listing silently skips a truncated
        // PGP ring, while a truncated keystore still lists and later looks like a wrong password.
        // Stage, force and validate the entire archive before touching any live file.
        //
        // A sibling keeps the staged files off the outbound walk and on the same filesystem.
        val staging = createStaging(destDir)
        try {
            cleanInterruptedExtractions(destDir.name, staging.toPath())
            val entries = extract(bundleBytes, destDir, staging, excludeBaseNames, maxEntries, maxTotalBytes, force)
            if (entries != expected) {
                throw ZipException("ZIP end record declares $expected entries but read $entries")
            }

            // Finish the walk before any rename. A late listing failure must reject the entire bundle.
            val files = buildList<File> { walkFiles(staging) { add(it) } }
            // This is a merge into an existing directory, so atomicity is per file. Each rename
            // publishes a complete file, but a later rename failure cannot undo earlier ones.
            for (source in files) {
                val relative = source.relativeTo(staging).path
                val target = File(destDir, relative)
                // Unchanged is the common case. Preserving identical bytes would fill the conflict
                // store with needless copies, and replacing them would reopen a window in which
                // a foreground edit could land and then be overwritten.
                if (isUnchanged(target, source)) continue
                createParents(target.absoluteFile.parentFile)
                preserveDisplaced(target, destDir, relative)
                replace(source, target)
            }
        } finally {
            removeStaging(staging.toPath())
        }
    }

    private fun createParents(directory: File) {
        if (directory.isDirectory) return
        val parent = directory.parentFile
        if (parent != null) createParents(parent)
        Files.createDirectory(directory.toPath())
        // replace syncs the file's parent. Each new directory also needs its own entry persisted.
        DurableFiles.syncDirectory(parent)
    }

    private fun extract(
        bundleBytes: ByteArray,
        destDir: File,
        staging: File,
        excludeBaseNames: Set<String>,
        maxEntries: Int,
        maxTotalBytes: Long,
        force: (FileOutputStream) -> Unit,
    ): Int {
        val destRoot = destDir.canonicalFile.toPath()
        val exclusions = exclusionsFor(destDir, excludeBaseNames)
        var entries = 0
        var total = 0L

        ZipInputStream(bundleBytes.inputStream()).use { zip ->
            var entry: ZipEntry? = zip.nextEntry
            while (entry != null) {
                if (++entries > maxEntries) {
                    throw BundleTooLargeException("bundle has more than $maxEntries entries")
                }
                val safeRelative = entry.name.replace('\\', '/')
                // The name the destination filesystem would resolve the entry to — see the KDoc.
                // Traversal first, so nothing below can be asked to resolve outside destDir.
                if (escapesRoot(safeRelative) || exclusions.excludes(File(destDir, safeRelative))) {
                    entry = zip.nextEntry
                    continue
                }
                val target = File(destDir, safeRelative)
                // Confine to destDir: a crafted entry name must not resolve outside the root.
                if (!target.canonicalFile.toPath().startsWith(destRoot)) {
                    entry = zip.nextEntry
                    continue
                }
                val staged = File(staging, safeRelative)
                if (entry.isDirectory) {
                    Files.createDirectories(staged.toPath())
                } else {
                    Files.createDirectories(staged.parentFile.toPath())
                    staged.outputStream().use { out ->
                        val buffer = ByteArray(8_192)
                        var read = zip.read(buffer)
                        while (read >= 0) {
                            total += read
                            if (total > maxTotalBytes) {
                                throw BundleTooLargeException("bundle exceeds $maxTotalBytes uncompressed bytes")
                            }
                            out.write(buffer, 0, read)
                            read = zip.read(buffer)
                        }
                        force(out)
                    }
                }
                zip.closeEntry()
                entry = zip.nextEntry
            }
        }
        return entries
    }

    // ZipInputStream stops at a missing local header even when the archive was cut short.
    // The single-disk ZIP end record is 22 bytes followed by a variable-length comment.
    private fun expectedEntryCount(bytes: ByteArray): Int {
        val zip = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        fun unsignedShort(offset: Int) = zip.getShort(offset).toInt() and 0xffff

        val last = bytes.size - 22
        for (end in last downTo maxOf(0, last - 0xffff)) {
            if (zip.getInt(end) != 0x06054b50 || unsignedShort(end + 20) != last - end) continue

            val count = unsignedShort(end + 10)
            val size = zip.getInt(end + 12)
            val start = zip.getInt(end + 16)
            // Negative 32-bit fields cannot fit in a ByteArray and include the ZIP64 sentinels.
            if (count == 0xffff || size < 0 || start < 0) {
                throw ZipException("ZIP64 or oversized central directory is unsupported")
            }
            if (unsignedShort(end + 4) != 0 || unsignedShort(end + 6) != 0 || unsignedShort(end + 8) != count) {
                throw ZipException("ZIP end record has inconsistent entry counts or spans multiple disks")
            }
            if (size != end - start || (count == 0 && start != 0)) {
                throw ZipException("Invalid ZIP central directory offset or size")
            }
            var record = start
            repeat(count) { index ->
                if (end - record < 46 || zip.getInt(record) != 0x02014b50) {
                    throw ZipException("Invalid ZIP central directory header at entry ${index + 1}")
                }
                // Each fixed header is followed by its name, extra field and comment.
                val length = 46 + unsignedShort(record + 28) + unsignedShort(record + 30) + unsignedShort(record + 32)
                if (length > end - record) throw ZipException("Truncated ZIP central directory entry ${index + 1}")
                record += length
            }
            if (record != end) throw ZipException("ZIP central directory does not end at the end record")
            return count
        }
        throw ZipException("Missing ZIP end record or invalid comment length")
    }

    /**
     * Suffix for the staging directory [unbundle] extracts into. Distinct from [TEMP_FILE_SUFFIX],
     * which names transient files inside an artifact directory. Both legacy and numbered siblings
     * must end in this suffix because sign-up reserves it against use as an account name.
     * The leading dot also separates new staging from a dotted account's legacy staging directory.
     */
    private const val UNBUNDLE_STAGING_SUFFIX = ".unbundle-staging"

    private fun createStaging(destDir: File): File {
        val random = SecureRandom()
        val ownerOnly = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        repeat(8) {
            val number = random.nextLong().ushr(1)
            val path = sibling(destDir, ".$number$UNBUNDLE_STAGING_SUFFIX", prefix = ".").toPath()
            try {
                return try {
                    Files.createDirectory(path, ownerOnly).toFile()
                } catch (_: UnsupportedOperationException) {
                    Files.createDirectory(path).toFile()
                }
            } catch (_: FileAlreadyExistsException) {
                // Leave the existing path alone and try a fresh name.
            }
        }
        throw IOException("Could not allocate a fresh bundle staging directory after 8 attempts")
    }

    private fun cleanInterruptedExtractions(destName: String, active: Path) {
        val legacy = "$destName$UNBUNDLE_STAGING_SUFFIX"
        val numbered = Regex("${Regex.escape(".$destName.")}[0-9]+${Regex.escape(UNBUNDLE_STAGING_SUFFIX)}")
        try {
            Files.newDirectoryStream(active.parent).use { siblings ->
                for (entry in siblings) {
                    val name = entry.fileName.toString()
                    if (entry == active || (name != legacy && !numbered.matches(name))) continue
                    if (Files.isDirectory(entry, NOFOLLOW_LINKS)) removeStaging(entry)
                }
            }
        } catch (failure: Exception) {
            KLogger.w(failure) { "Could not enumerate interrupted bundle extractions" }
        }
    }

    @OptIn(ExperimentalPathApi::class)
    private fun removeStaging(directory: Path) {
        try {
            // Path deletion never follows links into another directory.
            directory.deleteRecursively()
        } catch (failure: Exception) {
            KLogger.w(failure) { "Could not remove bundle staging directory $directory" }
        }
    }

    /**
     * Sibling of the artifact directory holding every version sync has displaced.
     *
     * A SIBLING, never a child, and that placement is the whole design. [bundle] walks every
     * descendant of the directory it is given, so a preserved secret ring stored inside the artifact
     * directory would be pushed to the peer on the next sync — a local safety copy turned into a
     * key-material leak. Being outside also puts it beyond the canonical-path confinement in
     * [unbundle], so no crafted zip entry can reach it, and outside both artifact listings, which
     * read only the artifact directory. That is why this design needs no filter at any bundle or
     * unbundle call site and no change to any listing: the location does the work a filter would
     * have had to do at eight places without ever being missed at one of them.
     */
    fun conflictStore(destDir: File): File = sibling(destDir, CONFLICT_STORE_SUFFIX)

    /**
     * `<prefix><destDir><suffix>`, resolved as a true **sibling** of [destDir].
     *
     * Both scratch directories this bundler keeps — staging and the conflict store — must sit
     * outside the tree being bundled, because [bundle] walks every descendant of its root and would
     * otherwise ship their contents to a peer. `absoluteFile` first is what makes that hold: a
     * single-segment relative path has a null parent, and the obvious `?: destDir` fallback then
     * places the directory *inside* the very tree it must stay out of, failing toward the leak.
     */
    private fun sibling(destDir: File, suffix: String, prefix: String = ""): File {
        val resolved = destDir.absoluteFile
        val parent = requireNotNull(resolved.parentFile) { "artifact directory has no parent: $destDir" }
        return File(parent, "$prefix${resolved.name}$suffix")
    }

    /**
     * The excluded names of [directory], resolved to the paths they actually denote.
     *
     * The exclusion set is a set of **names**, but which file a name denotes is decided by the
     * **filesystem**, and the two disagree more often than a name-based check can see:
     * `ALICE.pfx` and a decomposed spelling of an accented name are the same file as their
     * counterparts on APFS and NTFS; a username carrying a separator makes the exclusion string
     * `team/a.pfx` while the file's basename is `a.pfx`; Windows folds `alice.pfx.` onto
     * `alice.pfx`. Every one of those was a way for the identity store or a recovery key to be
     * bundled outbound or accepted inbound, and `IdentityStoreExclusionTest` demonstrates three
     * of them.
     *
     * Resolving both sides and comparing paths delegates the question to the thing that answers it.
     * It works for a file that does not exist yet too: two spellings of an absent path normalise to
     * the same string, so a peer's `<user>.pfx` is refused on a device that has none.
     *
     * Computed once per call, never per file — canonicalisation is a syscall.
     */
    private fun excludedPathsIn(directory: File, excludeBaseNames: Set<String>): Set<String> =
        excludeBaseNames.mapTo(HashSet()) { resolvedPathOf(File(directory, it)) }

    /**
     * The exclusion test for one directory, resolved once and then asked per file.
     *
     * There is exactly one implementation because there were four sites doing this by hand —
     * [bundle], [unbundle], [restorePreserved] and, missing it entirely, the local keystore import.
     * That last omission is what makes this worth extracting rather than tidying: import refused only
     * the identity store, so a file named `keyring.pmk` was accepted, displaced the live device
     * keyring, and left the master key unopenable — while [restorePreserved] then refused to put it
     * back, on the premise that an excluded file is never displaced. Import had quietly falsified
     * that premise.
     *
     * Resolution is what makes it correct and a name comparison is what makes it safe on a platform
     * whose canonicalisation does not fold the way its filesystem does; the union can only refuse
     * more. Names are trimmed of trailing dots and spaces and folded to lower case because Windows
     * resolves `alice.pfx.` and `ALICE.PFX` onto `alice.pfx`.
     */
    fun exclusionsFor(directory: File, excludeBaseNames: Set<String>): SyncExclusions =
        SyncExclusions(
            names = excludeBaseNames.mapTo(HashSet()) { it.lowercase() },
            paths = excludedPathsIn(directory, excludeBaseNames),
            fileKeys = excludeBaseNames.mapNotNullTo(HashSet()) { fileKeyOf(File(directory, it)) },
        )

    /**
     * The filesystem's own identity for [file] — device and inode on POSIX — or null where the
     * platform does not expose one.
     *
     * This is what catches a **hard link**, which neither comparison above can see: a hard link is an
     * independent directory entry for the same inode, so `canonicalPath` returns the link's own path
     * and the name is whatever it was called. `shared.pfx` linked to `alice.pfx` therefore matched
     * nothing and was zipped into an outbound bundle — the account's RSA private key on the wire,
     * under an innocent name.
     *
     * Nothing in this app creates hard links in an artifact directory. A backup tool, a restore, or a
     * sync client that de-duplicates by linking will, and none of those know this file is special.
     * That is the case worth closing: not an attacker, who could read the key directly anyway, but an
     * ordinary tool making an ordinary optimisation.
     *
     * Null on filesystems that do not report a key, which is why it only ever *adds* refusals.
     */
    private fun fileKeyOf(file: File): Any? = runCatching {
        Files.readAttributes(file.toPath(), BasicFileAttributes::class.java).fileKey()
    }.getOrNull()

    /** Built by [exclusionsFor]. Cheap to ask, so it can sit in a per-file filter. */
    class SyncExclusions internal constructor(
        private val names: Set<String>,
        private val paths: Set<String>,
        private val fileKeys: Set<Any>,
    ) {
        internal fun excludesName(name: String): Boolean {
            val resolvedBaseName = name.trimEnd('.', ' ').lowercase()
            return resolvedBaseName in names || resolvedBaseName.endsWith(TEMP_FILE_SUFFIX)
        }

        fun excludes(candidate: File): Boolean =
            excludesName(candidate.name) ||
                resolvedPathOf(candidate) in paths ||
                fileKeyOf(candidate)?.let { it in fileKeys } == true
    }

    /**
     * Whether [relative] escapes its root — a `..` **path component**, not the substring.
     *
     * `contains("..")` also matched innocent names like `backup..pfx`, which produced a silent
     * one-way sync hole: `bundle` shipped such a file on every push and every peer's `unbundle`
     * dropped it without a word, so the user watched it never arrive and had nothing to look at.
     * Traversal is a property of components, so that is what is checked.
     */
    private fun escapesRoot(relative: String): Boolean =
        relative.split('/', File.separatorChar).any { it == ".." }

    /** Absolute is the fallback, never the raw path: a relative one resolves against the CWD. */
    private fun resolvedPathOf(file: File): String =
        runCatching { file.canonicalPath }.getOrElse { file.absolutePath }

    /** Every version sync has displaced for [destDir], newest first. For the recovery UI. */
    fun preservedCopies(destDir: File): List<File> =
        conflictStore(destDir).listFiles()
            .orEmpty()
            .filter { it.isFile }
            .sortedByDescending { it.lastModified() }

    /**
     * Unlike interrupted extractions, preserved copies are only removed by the user.
     */
    private const val CONFLICT_STORE_SUFFIX = ".conflicts"

    /**
     * Cap for a conflict filename, in UTF-8 bytes. Filesystems typically stop at 255; the margin
     * covers the ones that do not.
     *
     * A nested entry flattens its whole path into one filename, so a path with legal components can
     * still exceed the limit. Without this cap the rename throws, and because the throw happens
     * before the replace the live file survives — but the unbundle aborts partway through its
     * commit loop, and it aborts again on every later sync carrying different bytes for that path.
     * A peer could wedge a directory's sync permanently, with nothing in the app to explain it.
     */
    private const val MAX_CONFLICT_NAME_BYTES = 200

    /** 128 bits: a collision here would put two different secret rings on one name. */
    private const val DIGEST_BYTES = 16

    private const val HEX = "0123456789abcdef"

    /** Separates the digest from a path recorded in full — the copy can be put back. */
    private const val PATH_COMPLETE = '-'

    /** Separates the digest from a path too long to record — the copy can only be exported. */
    private const val PATH_TRUNCATED = '~'

    /**
     * Names the file a preserve renames the live artifact onto before it knows what to call it.
     *
     * Readable on purpose: if the process dies between the capture and the final rename, this file
     * is left holding real key material, and [preservedCopies] deliberately still lists it. An
     * awkward name in the recovery list beats a secret ring hidden behind a name that looks like
     * scratch.
     */
    private const val CAPTURE_PREFIX = "preserving-"
    private const val CAPTURE_SUFFIX = ".partial"

    /** True when [live] already holds exactly what [incoming] would write. */
    internal fun isUnchanged(live: File, incoming: File): Boolean =
        live.isFile &&
            live.length() == incoming.length() &&
            live.readBytes().contentEquals(incoming.readBytes())

    /**
     * Moves [live] into [destDir]'s conflict store, where [relative] is its path within the bundle.
     *
     * **A rename, never a copy, and that is the design rather than a detail.** Copy-then-replace
     * preserves a snapshot taken at inspection time, which loses any write landing in between — and
     * writes do land in between, because push-receive is a background server while key edits are
     * foreground UI, and both `addSubKey` and `changeKeyPassword` rewrite the live path directly.
     * Renaming preserves whatever is actually there at the instant it is displaced, and fails in the
     * right direction: if it cannot happen, this throws and the caller never replaces anything.
     *
     * The store is derived from [destDir] — the directory being unbundled, and the value the
     * per-destination lock is keyed on — never from the live file's own parent. For a nested entry
     * the latter yields `destDir/sub.conflicts`, a **child** of the bundled tree, which the next
     * outbound bundle would ship to every peer: a local safety copy turned into a key-material leak.
     *
     * The window between this rename and the caller's replace is closed by
     * [ArtifactDirectoryLock], which every foreground writer into this directory takes as well —
     * that is the whole reason the lock registry sits in `data:crypto` rather than here. Before it
     * existed a writer could recreate the live path in that window and be overwritten unpreserved,
     * which was the last way sync could lose a version.
     */
    private fun preserveDisplaced(live: File, destDir: File, relative: String): File? {
        if (!live.isFile) return null

        val store = conflictStore(destDir).apply { mkdirs() }

        // Capture first, inspect second — the order is the whole correctness argument.
        //
        // Reading the live file to decide what to do and *then* acting on that same path is how
        // bytes get lost: a foreground key edit can publish a new version in between, and the
        // action is applied to bytes nobody ever looked at. That is not hypothetical — the PGP
        // writer rewrites secret rings straight onto this path with a truncating FileOutputStream,
        // no temp file and no rename, so mid-write the path holds a partial ring. An earlier
        // version of this function ended its equality branch with `live.delete()`, which meant a
        // version that landed in that window was deleted having never been preserved.
        //
        // This rename is atomic, so it takes whatever is genuinely there at that instant. Every
        // decision after it is made about a file inside the store, at a path no other writer knows.
        val captured = Files.createTempFile(store.toPath(), CAPTURE_PREFIX, CAPTURE_SUFFIX).toFile()
        DurableFiles.replace(live, captured)

        val bytes = captured.readBytes()
        val preserved = File(store, conflictName(bytes, relative))
        if (preserved.isFile && preserved.readBytes().contentEquals(bytes)) {
            // This exact version is already in the store. Verified byte for byte rather than
            // inferred from the name, because the name carries a digest and trusting a name match
            // would let a collision drop the only copy of a ring. Deleting is safe here in a way it
            // never was on the live path: this file is one this call created and nothing else can
            // reach it.
            captured.delete()
            return preserved
        }
        DurableFiles.replace(captured, preserved)
        return preserved
    }

    /**
     * Move whatever is live at [relative] inside [destDir] into the conflict store, if anything is.
     *
     * The same displacement [unbundle] performs, exposed for the writers that are **not** sync. Local
     * import is the one that matters: it keeps the source's own filename, so importing a ring or a
     * keystore whose name matches one already there used to replace it outright with
     * `Files.copy(REPLACE_EXISTING)`. Sync stopped being able to destroy key material; import could
     * still do it through a different door, and the invariant is about the artifact, not about which
     * code path reached it.
     *
     * Takes the same per-destination lock, and is reentrant, so a caller already holding it — the
     * import paths hold it across their own write — simply re-enters.
     *
     * @return the preserved copy, or null when nothing was live at that path.
     */
    fun preserveBeforeOverwriting(destDir: File, relative: String): File? = withDestinationLock(destDir) {
        // Confined like every other path this object accepts from a caller. Both callers pass a bare
        // filename today, so this is not reachable - but a public entry point that renames a live
        // file wherever it is pointed is an unsafe contract to leave lying around, and `unbundle` and
        // `restorePreserved` both check exactly this.
        val target = File(destDir, relative)
        if (escapesRoot(relative) ||
            !target.canonicalFile.toPath().startsWith(destDir.canonicalFile.toPath())
        ) {
            return@withDestinationLock null
        }
        preserveDisplaced(target, destDir, relative)
    }

    /**
     * `<path>.<digest>.<ext>` — the original name stays legible while the digest keeps it unique.
     *
     * The bundle-relative path is folded in, so `a/x` and `b/x` cannot land on one name in the flat
     * store. 128 bits of digest, not 64: a collision here means one preserved secret ring silently
     * replaces another, and the verify above turns that from destruction into a duplicate only if
     * the bytes really match.
     */
    private fun conflictName(displaced: ByteArray, relative: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(displaced)
            .take(DIGEST_BYTES)
            .joinToString("") { byte -> "%02x".format(byte.toInt() and 0xFF) }
        // Budget what is left after the digest, which must survive intact. Truncating the readable
        // half costs nothing: the digest is what makes the name unique, so two entries sharing a cut
        // prefix still separate unless their bytes match — and matching bytes are the one case where
        // sharing a name is correct.
        val budget = MAX_CONFLICT_NAME_BYTES - digest.length - 1
        val encoded = encodeRelative(relative)
        val fitted = encoded.takeUtf8Bytes(budget)
        // The separator records whether the path survived whole. A truncated path is NOT a path:
        // decoding it and treating it as a destination would "restore" a copy to a filename that
        // never existed, leaving the real artifact untouched while the copy left the store. Marking
        // it lets restore refuse rather than do something plausible and wrong.
        val separator = if (fitted == encoded) PATH_COMPLETE else PATH_TRUNCATED
        return "$digest$separator$fitted"
    }

    /**
     * Puts [preserved] back at the path it was displaced from inside [destDir].
     *
     * Restoring is itself a displacement, so it goes through the same preserve: whatever is live at
     * the target is renamed into the store before the restored bytes land. Undoing a sync must not
     * be a way to destroy the version the sync installed.
     *
     * The restore *moves* the copy out of the store rather than duplicating it. The bytes are then
     * live, which is the strongest place they can be — and it keeps the store meaning "versions that
     * are not live anywhere", which is what makes the recovery list readable.
     *
     * The byte-identical case needs no special handling and deliberately does not get any: the
     * preserve captures the live file, finds its content-addressed name already taken by [preserved]
     * itself, and drops the capture as a duplicate. Special-casing it would mean reading the live
     * file to decide and then acting on it, which is the ordering that loses concurrent writes.
     *
     * Takes the same per-destination lock as [unbundle], so a restore and an inbound push cannot
     * interleave on one directory.
     *
     * [excludeBaseNames] is the same set [unbundle] refuses inbound, and it is refused here for a
     * sharper reason. The [TEMP_FILE_SUFFIX] rule is applied alongside it, because [unbundle] refuses
     * both and a restore that honoured only one of them would put a publishing temp file back into a
     * live artifact directory — debris the writers' own cleanup no longer knows about.
     *
     * A copy in the store can only have got there by being displaced, and an excluded
     * file is never displaced — so a store entry naming one is either hand-placed or crash debris,
     * and restoring it writes a file the app treats as device identity. The worst of them is the
     * identity store's own **lock file**: restoring over it renames the locked inode away and installs
     * a fresh one, after which one process holds a lock on a file nothing else can see and two
     * commits can publish `<user>.pfx` at once. Exporting such a copy stays allowed; only putting it
     * back is refused.
     *
     * @return false when [preserved] is gone, its recorded path does not resolve inside [destDir], or
     *   that path names an excluded file.
     */
    fun restorePreserved(
        preserved: File,
        destDir: File,
        excludeBaseNames: Set<String> = emptySet(),
    ): Boolean = withDestinationLock(destDir) {
        if (!preserved.isFile) return@withDestinationLock false

        // A truncated path names no real destination, so there is nothing honest to restore to.
        if (!hasRecoverablePath(preserved)) return@withDestinationLock false

        val relative = originalPathOf(preserved)
        // Matched exactly as unbundle matches an inbound entry name, so the two cannot disagree about
        // what "an excluded file" means and let a path in through one door that the other refuses.
        // Traversal before resolution, matching unbundle's order.
        if (escapesRoot(relative) || exclusionsFor(destDir, excludeBaseNames).excludes(File(destDir, relative))) {
            return@withDestinationLock false
        }
        val target = File(destDir, relative)
        // Same confinement unbundle applies to a peer-authored entry name. The path here comes off a
        // filename on disk, which a user can edit, so it gets checked like anything else untrusted.
        if (escapesRoot(relative) || !target.canonicalFile.toPath().startsWith(destDir.canonicalFile.toPath())) {
            return@withDestinationLock false
        }

        target.parentFile?.mkdirs()
        val displaced = preserveDisplaced(target, destDir, relative)
        try {
            DurableFiles.replace(preserved, target)
        } catch (failure: Throwable) {
            // Put the displaced version back. A restore that fails halfway must not leave the
            // artifact directory with no file at that path at all: the app would then have no ring
            // or keystore there, which is a worse state than the one the user was trying to leave.
            // The store gives up nothing real by handing it back — those bytes become live again.
            displaced?.let { runCatching { DurableFiles.replace(it, target) } }
            throw failure
        }
        true
    }

    /**
     * Permanently deletes a preserved copy, under the same lock everything else on [destDir] takes.
     *
     * The lock is the point, which is why this exists rather than the caller deleting the file. An
     * unlocked delete races a restore of the same copy: the restore captures the live file, the
     * delete removes the copy, and the install then fails with the live path already vacated.
     */
    fun deletePreserved(preserved: File, destDir: File): Boolean = withDestinationLock(destDir) {
        preserved.delete()
    }

    /**
     * The bundle-relative path a preserved copy was displaced from, for display and for restore.
     *
     * Recovering it has to be exact, because restoring a copy means putting it back where it came
     * from. That is why [encodeRelative] escapes separators reversibly instead of flattening them to
     * underscores, and why the digest leads: it is a fixed 32 hex characters with no `-`, so the
     * first `-` is unambiguously the separator no matter what the path contains.
     *
     * Returns the whole name if it does not parse — a hand-copied file in the store is still a file
     * worth showing, and inventing a path for it would be worse than admitting the name is all there
     * is.
     */
    fun originalPathOf(preserved: File): String {
        val name = preserved.name
        val at = DIGEST_BYTES * 2
        if (name.length <= at || (name[at] != PATH_COMPLETE && name[at] != PATH_TRUNCATED)) return name
        if (!name.take(at).all { it in HEX }) return name
        return decodeRelative(name.substring(at + 1))
    }

    /**
     * Whether [preserved] records the full path it came from, and can therefore be put back.
     *
     * False when the path did not fit the filename budget. The bytes are fine and still exportable —
     * it is only the destination that is unknown, and guessing one is how a restore writes a file
     * nobody asked for while the artifact it was meant to replace sits there unchanged.
     */
    fun hasRecoverablePath(preserved: File): Boolean {
        val name = preserved.name
        val at = DIGEST_BYTES * 2
        return name.length > at && name[at] == PATH_COMPLETE && name.take(at).all { it in HEX }
    }

    /**
     * Escapes a bundle-relative path into a single filename, reversibly.
     *
     * `%` first, then the separator, so that decoding in the mirror order round-trips a path that
     * genuinely contains the escape sequence: `a%2Fb` encodes to `a%252Fb`, which decodes back to
     * `a%2Fb` rather than to `a/b`.
     */
    private fun encodeRelative(relative: String): String = relative
        .replace(File.separatorChar, '/')
        .replace("%", "%25")
        .replace("/", "%2F")

    private fun decodeRelative(encoded: String): String = encoded
        .replace("%2F", "/")
        .replace("%25", "%")

    /**
     * Longest prefix of this string whose UTF-8 encoding fits [maxBytes], cut on a char boundary.
     *
     * Bytes rather than characters because that is what the filesystem limits, and these names come
     * from peer-authored zip entries, which may be any UTF-8 at all.
     */
    private fun String.takeUtf8Bytes(maxBytes: Int): String {
        if (maxBytes <= 0) return ""
        var used = 0
        val out = StringBuilder()
        for (character in this) {
            val size = character.toString().toByteArray(Charsets.UTF_8).size
            if (used + size > maxBytes) break
            out.append(character)
            used += size
        }
        return out.toString()
    }

    class BundleTooLargeException(message: String) : Exception(message)
}
