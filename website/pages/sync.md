# Syncing

Sync is manual, mutual, and local. Two paired devices exchange one kind of artifact at a time, passwords, PGP keys, or keystores, directly over your LAN. There is no background sync, no schedule, no relay, and nothing listens when you are not actively syncing.

## Running a sync

The Passwords, PGP Keys, and Keystores screens each have a sync icon in the top bar. Each syncs only its own artifact.

1. Tap sync on device A. If more than one device is paired, choose which. A banner with a 60-second countdown and a cancel button appears: A is waiting for its peer.
2. Tap the same sync icon on device B within that minute.
3. Both devices push, then pull and merge. Keep both apps open until the banners clear.

If the peer never taps, A reports "Peer did not enter sync mode" and you can try again. Both devices must run the same app version; cross-version sync is unsupported.

### What happens underneath

1. A checks that the chosen device is paired and not quarantined, then starts its own receive server on port 2323, mutual TLS only.
2. A pushes its encrypted artifact to B, retrying every 3 seconds for up to 60 seconds while B's server comes up.
3. On the first successful push, A immediately pulls B's artifact and merges it.
4. A holds its own server open until B has completed the same push and pull, or the 60-second window ends, so the slower device is not cut off.
5. A's server stops when the session ends, however it ends.

Transfers are whole artifacts, never deltas: the complete vault, or the complete set of keyrings or keystores.

## What moves, and what never does

| Artifact | What is sent |
| --- | --- |
| Passwords | Every vault entry, including the deletion records described below |
| PGP keys | Public *and secret* keyrings, matched by filename |
| Keystores | Keystore files, matched by filename |

Device identity and recovery material is **never** synced, in either direction. Each device generates and keeps its own:

```text
keystore/<user>/keyring.pmk        (and keyring.pmk.next)
keystore/<user>/<user>.pfx         (and its .bak / .lock siblings)
keystore/<user>/hybrid.key
keystore/<user>/mldsa.key
keystore/<user>/portable-recovery.pmk   (and portable-recovery.previous)
keystore/<user>/<user>.recovery.p12
keystore/<user>/<user>.recovery.crt
```

The consequence is worth stating plainly: **a second device is not a backup.** It replicates your entries, not the keys that unlock them on this device. See [Backup & restore](backup.md).

## How password entries merge

Entries are matched by a hidden internal ID, never by name. Two entries called "gmail" that were created separately on two devices are two entries, and both survive.

- **Every entry on either device survives**, unless one side deleted it.
- **Same entry edited on both devices:** the copy with the newer modification time wins as a whole. There is no field-by-field merge, so concurrent edits to different fields of one entry keep only one side's changes. Timestamps are raw device clocks; on a tie the local copy stays.
- **Deletions stick, and beat a conflicting edit.** A deleted entry leaves a deletion record behind, so the deletion travels with the next sync instead of being undone by it. If the other device edited the same entry in the meantime, the deletion still wins. There is no undelete; re-adding the entry is the way back.
- **Deletion records expire after 90 days.** A device that has been out of contact for longer can bring an entry back when it finally syncs. That is the trade every tombstone scheme makes to keep the vault from growing forever.
- **Entry history is unioned.** Each entry carries a small activity log; a merge keeps both sides' records.
- **Renames are safe** for entries created by current builds. Very old builds derived an entry's ID from its name and username, so renaming one of those can produce a duplicate after sync. Delete the extra.

An inbound vault is verified before anything is written: the TLS pin, the payload signature, and the pinned sealing key all have to check out. The merged result is re-sealed under this device's own keys; what crossed the wire is never stored as-is.

## How PGP keys and keystores merge

These are file-level. Same filename means the received copy takes the place of yours, with no timestamp comparison. Files only one side has are kept. Deletions do not propagate; delete a key on both devices.

Nothing is destroyed by that replacement. The copy that was displaced is renamed, never copied, into a sibling folder, `pgp/<user>.conflicts/` or `keystore/<user>.conflicts/`, and listed under Settings → **Replaced Versions**, where you can restore it, export it (after re-entering your login password), or delete it. That folder is outside the tree sync walks, so a displaced secret ring is never shipped to a peer by accident.

Still, give the files you create names you would not pick twice. Two devices that each create a keystore called `work.pfx` are creating different files under one name, and the first sync between them swaps one for the other. A new profile starts with no keys and no keystores on purpose: you make what you need on the Create screens, and a second device inherits them by syncing rather than by minting its own.

## Sync activity

Settings → **Sync Activity** keeps a per-device log of the last 100 sessions: when, which artifact, which device, and how it ended, including cancellations. It is the first place to look when a sync did not do what you expected.

## When the peer moved

The address a device was paired at is not the only one Passman knows. Every address a peer has actually answered on is remembered, and before dialling, Passman checks which of those sit on a network this device is currently attached to.

- **Back on a network you have synced on before:** the remembered address is tried first and normally works.
- **Peer's address changed on the same network** (DHCP gave it a new lease): the chooser lets you change the address, or you re-run pairing under the same device name.
- **First time on a new network:** none of the remembered addresses is plausible, and Passman says so in about 8 seconds instead of retrying a dead address for a minute. Re-pair under the same name with the new address.

There is no broadcast discovery. Nothing in Passman announces itself on a network.

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| "Peer did not enter sync mode" | The other device did not tap sync within 60 seconds. Tap on both, the second within a minute of the first. |
| "Host not paired" | The address resolved to a device that is not in your paired list. Check the address, or re-run pairing under the same name. |
| "Peer is on another network" | None of the peer's known addresses is on a network this device is on. Re-pair with the current address. |
| Operation not permitted | The peer did not allow that artifact (passwords, PGP, keystores) when pairing. Tick the box on the device's row. |
| Nothing happens at all | A firewall blocking port 2323, or an access point isolating clients (common on guest Wi-Fi). Put both devices on the same normal LAN and check both run the same app version. |
| A key the other device cannot read | PGP keys can use algorithms an older build does not know. The older device refuses such a key rather than importing something broken. Update both devices, or create keys with RSA or Ed25519 + Curve25519, which every build understands. |

## On the wire

For the technically curious. Sync data moves over mutual TLS on port 2323: client certificates required, TLS 1.3 preferred with 1.2 permitted, both ends pinned to the exact public keys exchanged at pairing, and with zero paired devices the server trusts nobody. Inside that channel every payload is additionally sealed to the keys pinned at pairing: X25519 + ML-KEM-768 hybrid encryption to an AES-256-GCM key, with an ML-DSA-65 signature over the envelope. Pairings still in the legacy state use RSA-OAEP + AES-GCM until upgraded. The transport identity itself is RSA-2048 and is not quantum-resistant; the payload sealing is what covers harvest-now-decrypt-later.

The full picture, including what a passive observer can and cannot learn, is in the [Security model](security.md#what-sync-does-on-the-wire).
