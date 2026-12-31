package ai.passman.platform.repository

import java.io.File
import java.nio.file.Files
import kotlin.uuid.Uuid

/**
 * What an inbound password database is called while it waits in `database/tmp` for the user to
 * choose Merge, Overwrite or Delete.
 *
 * **The staging name is a local decision, never the peer's.** It used to be whatever `fileName` the
 * upload carried, and the sender built that from *its own* `userName.hashCode()` — while
 * [VaultReconciler] would only ever consume a file named after the **receiver's** username. Two
 * devices whose accounts are named differently therefore staged a file nothing would ever read:
 * Merge and Overwrite both reported success, changed nothing, and left the copy behind for good. It
 * survived because the only test that stages a file stages it under the receiver's hash, which is
 * the one case where the two names agree.
 *
 * One fixed name rather than one per peer, deliberately. Only one staged vault can be acted on — the
 * reconcile screen offers a single choice, not a list — so keeping a file per sender would grow a
 * directory of stale sealed vaults that a later Merge could resurrect rows from.
 * Captures from a failed or interrupted action are the exception and keep their own names.
 */
internal object VaultStaging {

    /** The only name this build writes an inbound vault under. */
    const val INBOUND_VAULT = "inbound-vault"

    /**
     * The old fixed capture name. New captures append a unique suffix.
     *
     * **Capture first, act second** — the same rule the conflict store follows. A reconcile reads the
     * staged bytes, spends a decrypt and a merge on them, and then deletes the file; without the
     * rename, a push that lands in that window is written to the same name and deleted unread, after
     * its sender was already told 200. Renaming means the delete can only ever remove the bytes that
     * were actually merged, and the new arrival is simply the next reconcile's payload.
     */
    const val RECONCILING_VAULT = "inbound-vault.reconciling"

    /**
     * Prefix for the file an upload is still being written into.
     *
     * The receive handler writes here and then renames onto [INBOUND_VAULT], because the reconcile
     * captures that name by rename and a direct write is not atomic: a capture landing mid-write
     * takes the inode with it, so the reconcile reads a truncated vault and the sender — already
     * told 200 — loses its payload. A rename cannot be observed half-done, so the staged name is
     * always either absent or a complete vault.
     *
     * Unique per upload, so two peers arriving together cannot interleave into one temp file. The
     * completed rename is still last-writer-wins, which is what a single staging slot means.
     */
    const val INCOMING_PREFIX = "inbound-vault.incoming."

    /** A staged vault claimed by the post-sync redundancy check; unique per check, claimed by rename. */
    const val CHECKING_PREFIX = "inbound-vault.checking."

    /** True for a partial upload's temp file — never reconcilable, but the user's Delete clears it. */
    fun isIncoming(fileName: String): Boolean = fileName.startsWith(INCOMING_PREFIX) && !fileName.endsWith(".part")

    private fun isCapture(name: String): Boolean =
        name == RECONCILING_VAULT || name.startsWith("$RECONCILING_VAULT.")

    /**
     * Move a staged vault aside so this reconcile owns it.
     *
     * A file already under a working name is a capture from an earlier attempt.
     * Keep its name and its place among equal timestamps.
     */
    fun capture(staged: File): File {
        if (isCapture(staged.name)) return staged
        val working = File(staged.parentFile, "$RECONCILING_VAULT.${Uuid.random()}")
        Files.move(staged.toPath(), working.toPath())
        return working
    }

    /**
     * True for a file the reconcile action should consider.
     *
     * [INBOUND_VAULT] is what the receive handler writes. A [RECONCILING_VAULT] name
     * is a capture that never finished — the process died mid-merge — and it is
     * still the peer's vault, so a later pass must be able to pick it up rather than leave it
     * stranded; a [CHECKING_PREFIX] name is the same thing for the redundancy check. The
     * receiver-hash name is what builds before this fix wrote, which is reconcilable only when the
     * two devices' usernames happened to match.
     */
    fun isStagedVault(fileName: String, userName: String): Boolean {
        if (fileName.endsWith(".part")) return false
        return fileName == INBOUND_VAULT ||
            isCapture(fileName) ||
            fileName.startsWith(CHECKING_PREFIX) ||
            fileName == userName.hashCode().toString()
    }
}

/**
 * The size and timestamp of one push, taken from the incoming temp file *before* the rename that
 * publishes it — never off [VaultStaging.INBOUND_VAULT], which any peer's next push may already
 * have replaced by the time the pushing handler gets round to recording it.
 */
internal data class StagedBytes(val length: Long, val mtime: Long)

/** What one peer's push left in the staging slot, and which sessions it could have been for. */
internal data class StagedPush(
    val sender: String,
    val epochIds: Set<Long>,
    val length: Long,
    val mtime: Long,
)
