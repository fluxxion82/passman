# Syncing

Sync is manual and mutual. Two paired devices exchange one kind of artifact at a time, passwords, PGP keys, or keystores, over a direct network connection, usually on your LAN. There is no background sync, schedule, or relay. Starting a sync opens the data listener on port 2323. **Receive** mode under Settings → **Transfer Passwords** also opens that listener so a paired device can send you passwords. The [pairing listener](pairing.md#before-you-start) uses its own port.

## Running a sync

The **Passwords**, **PGP**, and **KeyStores** screens each have a sync icon in the top bar. Each syncs only its own artifact.

1. Tap the sync icon on device A. If you have more than one pairing, choose the peer in **Sync with device**. The banner shows "Waiting for peer at 192.168.1.20…" and "Tap Sync on the other device. 60s remaining." with the actual address and time left. The countdown starts at 60 seconds, or 10 seconds if Passman can tell that none of the saved addresses is on a network this device is on.
2. Tap the same artifact's sync icon on device B before A's countdown ends. Choose device A if asked.
3. Each device pushes its copy, then pulls and merges its peer's copy. After the push, the banner says "Syncing with 192.168.1.20…" with the peer's address. You can tap **Cancel** while waiting or syncing. Keep both apps open until both devices report success.

If the normal countdown runs out before a push succeeds, Passman reports "Couldn't reach the other device. Make sure it's awake and tap Sync on it too." See [Troubleshooting](#troubleshooting) for the other messages.

Run the same app version on both devices. Cross-version sync is unsupported, and the app lets you attempt it without checking versions. An older build that predates entry activity can drop the deletion record and sync the entry back as live.

### What happens underneath

1. A checks the saved pairing and looks for duplicate records for the same peer. It then opens its receive listener on port 2323, which requires mutual TLS. A pairing that needs re-verification cannot transfer data.
2. A tries the peer's saved addresses and pushes its encrypted artifact when it reaches B. Passman waits three seconds between retries, capped by the time left. Address checks and retries for the push and pull all share the same 60- or 10-second countdown.
3. On the first successful push, A immediately pulls B's artifact and merges it.
4. After its own success, A keeps listening until B completes its push and pull for the same artifact or the shared countdown ends.
5. The session releases the listener when it ends. The listener closes once every session or **Receive** mode using it has ended.

Each transfer sends a whole artifact in one direction. Password sync sends all vault entries. PGP and keystore sync send a bundle of the eligible files in the artifact's directory.

## What moves, and what never does

| Artifact | What is sent |
| --- | --- |
| Passwords | Every vault entry, including the deletion records described below |
| PGP keys | Public *and secret* keyrings, matched by path relative to the PGP directory |
| Keystores | User keystore files, matched by path relative to the keystore directory |

The keystore bundle excludes the device identity and recovery files below in both directions. Each device keeps its own copies. Both PGP and keystore sync also exclude temporary files ending in `.tmp`.

```text
keystore/<user>/keyring.pmk        (and keyring.pmk.next)
keystore/<user>/<user>.pfx         (and its .bak / .lock siblings)
keystore/<user>/hybrid.key
keystore/<user>/mldsa.key
keystore/<user>/portable-recovery.pmk   (and portable-recovery.previous)
keystore/<user>/<user>.recovery.p12
keystore/<user>/<user>.recovery.crt
```

The consequence is worth stating plainly: **a second device is not a backup.** Sync copies your entries to the other device, but the keys that unlock this device's vault stay here. Follow [Backup & restore](backup.md) to keep a recoverable copy of this vault.

## How password entries merge

Entries are matched by their UUID, an internal identifier. Two entries called "gmail" that you create separately on current builds have different UUIDs and both survive.

- **Entries found on just one device are kept.** If both devices have a copy with the same UUID, the merge keeps one result for that UUID.
- **Same entry edited on both devices.** For two live copies, the newer modification time (`dateCreated`) wins for the name, username, password, website, notes, TOTP seed, and custom fields. Those fields come from one copy, so concurrent edits to different fields can lose one side's changes. The timestamp comes from each device's clock. On a tie, each device keeps its local values.
- **Deletions stick and beat a conflicting edit.** A deleted entry leaves a deletion record behind, so the deletion travels with the next sync. If the other device edited the same entry in the meantime, the deletion still wins, whatever the clocks say. To use those credentials again, add a new entry.
- **Deletion records expire after 90 days.** A device that has been out of contact for longer can bring an entry back when it finally syncs. Expiry keeps old deleted entries from accumulating in the vault.
- **Entry history is combined.** The merge keeps the earliest known creation time (`createdAt`) and combines activity records from both devices, removing duplicates. It keeps up to 20 records, giving deletion records priority and filling the remaining space with the newest other records.
- **A UUID survives a rename.** When Passman first reads a legacy row without a UUID, it derives one from the row's name and username. If either value already differs between the two devices, the copies can appear as separate entries after sync. Delete the extra if both represent the same credential.
- **Two legacy rows with the same name and username share one UUID.** Passman cannot tell them apart. A merge keeps only one of them, and deleting one can make a later merge delete the other too. If you have such a pair from an old version, separate it as described below before you sync again.

Passman checks the TLS pin and applies the saved pairing's payload rules before accepting incoming vault data. A signed pairing requires a hybrid envelope and a signature verified against the peer's pinned signing key. A legacy pairing can also accept unsigned payloads. Passman seals the merged vault under this device's own keys.

### Separate two old entries with the same name and username

While both rows exist, **each of them opens the same credential**, the first of the two. Checking one after the other does not show you the second one, so do not delete both together.

1. Do not sync until you have finished, and keep a copy of your vault file and what you need to open it.
2. Open one of the two rows. Add its credential as a new entry with a different name, then open the new entry and check it.
3. Delete only one of the old rows. Passman deletes the one you have just copied.
4. Open the old row that is left. It now shows the second credential. If it shows the first one again, stop and keep everything.
5. Add this one as a new entry too and check it. Then delete the last old row.

## How PGP keys and keystores merge

Passman compares files by path relative to the PGP or keystore directory. Identical files are skipped. A differing file at the same relative path replaces the local one regardless of timestamp. Files absent from the incoming bundle stay where they are. To delete a key or keystore on both devices, delete it on each one.

Passman moves the displaced copy into a sibling folder, `pgp/<user>.conflicts/` or `keystore/<user>.conflicts/`, and lists it under Settings → **Replaced Versions**. **Restore** puts that copy back and preserves the version it replaces. **Restore** is available only if Passman recorded the full original path. Otherwise, use **Export** and replace the file by hand. **Export** asks for your master password in **Confirm it's you**. To discard a preserved copy, tap **Delete** and then **Delete permanently**. The sibling folder is outside the directory sync sends.

Give the files you create distinct names. If both devices create different files called `work.pfx` at the same relative path, sync can replace the active copy on either device. A new profile has its own device identity, with no PGP rings or starter user keystore. Use **Create** to make those files or sync them from a paired device.

Incoming PGP and keystore bundles are limited to 1,024 entries and 50 MiB of uncompressed data. The data listener also caps upload requests at 25 MiB on the wire. Sync installs PGP ring files even if the receiving build cannot read their algorithms. The receiving build may omit an unreadable key from its list or refuse to use it.

## Sync activity

Open Settings → **Sync Activity** to see the last 100 sessions for the signed-in account on this device. The **Sync activity** screen shows when each session happened, the artifact, the peer, and the outcome, "Synced", "Failed", or "Cancelled". Failed sessions show the reason you saw when the sync failed.

## When the peer moved

Passman tries the saved address first, then up to four distinct addresses where sync has succeeded, most recent first. An address joins that history only after a completed sync.

- **Back on a network you have synced on before.** Passman can try the address from that earlier sync if the saved address no longer reaches the peer.
- **Peer's address changed.** In **Sync with device**, tap the pencil beside the peer (for example, **Edit address for Laptop**), enter the new address and tap **Save**. **Devices** on a sync error opens the same dialog, even if you have only one pairing. Saving the address leaves the pinned keys in place.
- **None of the saved addresses is on your current network.** When Passman can tell that this is the case, the countdown is 10 seconds instead of 60. It still tries the addresses because a route to the peer may be available. If the peer has a new reachable address, edit the saved address and retry.

Passman dials these addresses directly. It does not use broadcast discovery.

## Troubleshooting

The examples below use `Laptop` and `Desk` as device names and `192.168.1.20` as an address. Where a message says "Settings > Trusted Devices", open Settings → **Manage Paired Devices**.

| Symptom | Likely cause and fix |
| --- | --- |
| "Couldn't reach the other device. Make sure it's awake and tap Sync on it too." | The normal countdown ended before the push succeeded. Wake both devices and start the same sync on each before the countdown ends. Check that TCP 2323 is reachable and that your Wi-Fi lets devices talk to each other. If the peer has moved, tap **Devices** and edit its address. |
| "'Laptop' isn't on this network. Its saved addresses belong to a different one - bring both devices onto the same Wi-Fi, then tap Sync on both. If you're on guest or public Wi-Fi, it may block devices from reaching each other." | The shortened countdown expired before a push succeeded. Check which network each device is on. If the peer's address has changed, open **Devices** and save its current address. |
| "'Laptop' answered but refused the secure connection (2 address(es) tried). Check both devices' clocks are correct, then re-pair 'Laptop' from Settings > Trusted Devices." | The saved addresses failed the pinned TLS check. Check both clocks and make sure the reachable address belongs to the intended peer before confirming a fresh pairing. |
| "The same device was paired more than once ('Laptop', 'Desk'). In Settings > Trusted Devices, remove all but one of these pairings, then tap Sync again." | Two names share one TLS pin. Keep one pairing under **Manage Paired Devices**, remove the other, and retry. |
| "Reached 192.168.1.20 and pushed, but lost the connection before the pull confirmed it. Your data may already be on the peer." | The push succeeded and pull retries ran out of time. Check the peer for the data, then retry with both apps open. |
| "Could not fetch peer's public key. Is the peer in Receive mode?" | The app could not fetch the hybrid key for a legacy pairing. Check that the peer is ready to sync and both apps are the same version. You can also use **Upgrade pairing security** to pin the key. |
| "sync refused: pairing with 'Laptop' requires re-verification before it may sync again" | The saved pairing is paused. Open **Manage Paired Devices** and tap **Re-verify pairing**. |
| "operation 'pgp-keys' not permitted for this device" | This is an example of the reason included in a push or pull error. On the device that refused the request, open **Manage Paired Devices** and check the relevant box under **Allowed sync** on the other device's card. If the pairing needs re-verification, tap **Re-verify pairing** there. |

## On the wire

Sync data moves over mutual TLS on port 2323. The server requires a client certificate, prefers TLS 1.3, and permits TLS 1.2. Both ends check the SHA-256 fingerprint of the peer's DER-encoded public key (SPKI) against their saved pin. With no paired devices, the server trusts nobody.

A signed pairing uses the peer's pinned X25519 + ML-KEM-768 hybrid key to seal payloads with AES-256-GCM. It requires an ML-DSA-65 signature over the envelope and verifies it against the pinned signing key. Legacy pairings fetch the peer's hybrid key over pinned mutual TLS and send hybrid-encrypted payloads, signed when the peer supports it. They accept unsigned or signed hybrid payloads. **Upgrade pairing security** pins the post-quantum keys and makes ML-DSA signatures mandatory. The RSA-2048 transport identity is classical. The hybrid payload encryption supplies the post-quantum confidentiality layer.

The full picture, including what a passive observer can and cannot learn, is in the [Security model](security.md#what-sync-does-on-the-wire).
