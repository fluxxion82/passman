package ai.passman.domain.connectivity.model

import kotlinx.serialization.Serializable

/** The distinct sync operations a trusted device can be authorized for, individually. */
object SyncOps {
    const val PASSWORDS = "passwords"
    const val PGP = "pgp-keys"
    const val KEYSTORE = "keystore"
    val ALL: Set<String> = setOf(PASSWORDS, PGP, KEYSTORE)

    const val RECEIVE = "receive"
}

/**
 * A peer device the user has explicitly trusted by confirming its public-key fingerprint
 * out-of-band (typically by comparing fingerprints side-by-side at pairing time).
 *
 * The transport pins each connection to [fingerprint] (SPKI pin) over mutual TLS, so only paired
 * devices can connect at all. [allowedOps] narrows this further per device: a device paired for
 * password sync need not be allowed to push/pull PGP keys or keystores. Defaults to all ops for
 * backward compatibility with pairings stored before per-op authz existed.
 */
@Serializable
data class TrustedDevice(
    val name: String,
    /** Frozen RSA SPKI mTLS pin. Composite identity material must never replace this value. */
    val fingerprint: String,
    val lastHost: String,
    /**
     * Addresses a **pinned session actually succeeded on**, most recent first, capped at
     * [MAX_KNOWN_HOSTS].
     *
     * A peer answers on a different address on every network its owner carries it to, and a single
     * [lastHost] is only ever right for the last one — so returning to a network already synced on
     * used to mean retrying a dead address for the whole sync budget. Trying these first turns that
     * into a probe.
     *
     * Three things it deliberately is not:
     * - **Not a guess log.** Only a completed session adds an entry. A user-typed address goes to
     *   [lastHost] through `updateHost` and stays out of here, because a wrong guess admitted once
     *   would be probed on every sync from then on.
     * - **Not unbounded.** Four covers home, office, a hotspot and one friend's house; past that,
     *   guessing costs more than failing fast.
     * - **Not on the wire.** [TrustedDevice] is serialized into this device's own store only, never
     *   into a sync payload, so this field is not bound by the wire-format rules.
     *
     * No migration: the store decodes with `ignoreUnknownKeys`, so a record written before this
     * field existed reads back with an empty list, and [lastHost] is tried first regardless. An older
     * build reading a newer record drops the key and loses the history on its next write — it
     * degrades to the previous behaviour and never corrupts anything.
     */
    val knownHosts: List<String> = emptyList(),
    val lastSyncedAt: Long = 0L,
    val allowedOps: Set<String> = SyncOps.ALL,
    val hybridPublicKey: String? = null,
    val mldsaPublicKey: String? = null,
    val identityDigest: String? = null,
    val pairingSecurity: PairingSecurity = PairingSecurity.LegacyRsa,
) {
    /** Compare RSA fingerprints in the same pin form as the TLS transport. */
    fun hasSameKeyAs(otherFingerprint: String): Boolean =
        fingerprint.replace(":", "").lowercase() == otherFingerprint.replace(":", "").lowercase()

    companion object {
        /** Home, office, a hotspot and one friend's house. Past that, failing fast beats guessing. */
        const val MAX_KNOWN_HOSTS = 4
    }
}

/** The security level accepted for a persisted pairing. */
@Serializable
enum class PairingSecurity {
    /** Existing RSA-SPKI-pinned pairing that has not completed the post-quantum ceremony. */
    LegacyRsa,

    /** A previous signed pairing needs an explicit new safety-number confirmation before it can sync. */
    AwaitingConfirmation,

    /** Both peer PQ public keys were confirmed and signed hybrid sync is required. */
    SignedHybridRequired,
}
