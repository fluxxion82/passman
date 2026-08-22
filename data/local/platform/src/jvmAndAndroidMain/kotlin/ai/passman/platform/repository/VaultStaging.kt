package ai.passman.platform.repository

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
 */
internal object VaultStaging {

    /** The only name this build writes an inbound vault under. */
    const val INBOUND_VAULT = "inbound-vault"

    /**
     * True for a file the reconcile action should consider.
     *
     * Accepts the receiver-hash name that older builds wrote as well, so a vault staged before this
     * fix — which is to say, one staged by a peer whose account happened to share this device's
     * username — is still reconcilable rather than being stranded a second time.
     */
    fun isStagedVault(fileName: String, userName: String): Boolean =
        fileName == INBOUND_VAULT || fileName == userName.hashCode().toString()
}
