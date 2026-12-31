# Passman

A local-only password manager for Android and Desktop, built with Kotlin Multiplatform and Compose Multiplatform.

There is no cloud, no account server, and no telemetry. Vaults live on your devices, and two devices you own sync directly over your LAN — mutually authenticated TLS on the wire, post-quantum hybrid encryption on the payload.

> **Status: alpha.** The cryptographic design is documented in detail, but the code has not had an independent security audit. Use accordingly.

## Highlights

- **Local-only by design.** No cloud service to breach, no online account to phish, no relay between your devices.
- **One memory-hard gate.** The login password goes through Argon2id (64 MiB, t=3) to unwrap a device keyring. Device-local protection keys derive from a random 32-byte Device Master Key via HKDF. The current vault is a CMS envelope with AES-256-GCM content and an AES-256 key-wrap recipient. The wrapping key derives from the recovery secret, a 24-word English BIP39 phrase for new profiles. The device keyring protects the local record of that secret. Someone holding only a copied vault file would need the recovery secret to open it. Guessing your login password against the vault file alone won't get them there.
- **Post-quantum sync.** On upgraded pairings, payloads are sealed with X25519 + ML-KEM-768 (hybrid AND-construction) and signed with ML-DSA-65. Harvest-now-decrypt-later against recorded sync traffic is covered.
- **Explicit pairing ceremony.** Scan a QR code, copy a pairing code, or compare a 60-digit safety number rendered on both screens — no trust-on-first-use. Each device saves the pairing when you confirm it on that device.
- **Compose Multiplatform UI** shared between Android and Desktop; an iOS port is planned.

## How syncing works

Sync is manual, mutual, and local. Two paired devices exchange one artifact at a time — passwords, PGP keys, or keystores — directly over your LAN. There is no background sync and no relay. A device listens for transfers during sync and while you have it in **Receive** mode, and opens a separate listener for pairing.

### One-time setup: pairing

1. On **both** devices, open **Settings → Manage Paired Devices**. Each device shows a QR code. On Android, tap **Scan QR** and scan the other device's code. Alternatively, tap **Copy code** on one device, choose **Enter address manually** on the other, paste the code into **Peer address or pairing code** and tap **Start pairing**.
2. Prefer typing the addresses yourself? Choose **Enter address manually** on both devices, enter the other's LAN IP address on each and tap **Start pairing**. Both screens show the same **60-digit safety number** in four rows: 30 digits for each device. Compare the rows by eye and tick each one that matches; you can confirm once all four are ticked. A verified QR or pasted-code exchange does this check cryptographically, so you won't be asked to tick anything. Versions up to 1.0.7 show 25 digits instead, which cannot be compared with 60. Update the older device or pair with a code.
3. Give the peer a name and tap **Confirm pairing** on each device. Each side saves its own confirmation — cancelling on one device does not undo a confirmation you've already made on the other.
4. A new pairing allows all three kinds of sync. On each device, use the **Allowed sync** checkboxes on the other device's card to choose what it may sync — **Passwords**, **PGP**, **Keystore**. These are enforced on every request, not just in the UI.
5. To look at a saved pairing again later, tap **Check safety number** on the other device's card, on both devices, and compare. If the numbers differ, remove the pairing and pair again with a code. A new pairing allows all kinds of sync, so set **Allowed sync** again on both devices before syncing.

Passman tries the peer's saved address and remembers up to four addresses where sync has succeeded. If a device's IP changes later (DHCP renewal, new router), open **Sync with device**, tap the pencil beside the device, enter the new address and tap **Save**. You can also get there by tapping **Devices** on a sync error. Editing the address leaves the pinned keys alone. Re-pairing under the same name can replace those keys if the device presents a different identity.

### Syncing

The Passwords, PGP, and KeyStores screens each have a sync icon in the top bar, and each syncs only its own artifact.

1. Tap sync on device A. If you have more than one paired device, pick the one you want to sync with. A banner with a countdown (and a cancel button) appears — normally 60 seconds, shortened to 10 if Passman can tell that none of the saved addresses belongs to a network you're on.
2. Tap the same sync icon on device B before the countdown runs out, choosing device A if prompted.
3. Both devices push, then pull and merge. Keep both apps open until the banners clear. If the normal countdown expires without reaching the peer, you get "Couldn't reach the other device. Make sure it's awake and tap Sync on it too."

Transfers are whole-artifact — the full password vault, or complete key bundles — not deltas. Both devices must run the same app version.

### What gets synced — and what never is

- **Passwords** — every vault entry, merged (see conflicts below).
- **PGP keys** — public *and secret* keyrings, matched by filename.
- **Keystores** — keystore files, matched by filename.

Device identity and recovery material is **never** synced, in either direction: `<user>.pfx` (and its `.bak` / `.lock` siblings), `keyring.pmk` / `keyring.pmk.next`, `hybrid.key`, `mldsa.key`, `portable-recovery.pmk` / `.previous`, and `<user>.recovery.p12` / `.crt`. Each device keeps its own. The consequence is worth stating plainly: **a second device is not a backup.** It replicates your entries, but not the keys that unlock them on this device — back up the encrypted vault file in `database/` and the whole `keystore/<user>/` directory yourself. Keep that device's recovery phrase or password separately. Restore `database/` and `keystore/<user>/` from the same backup.

**Portable vault recovery.** Open **Settings → Portable Vault Recovery** and enter your master password. Save the recovery phrase or password outside Passman. It opens the current vault file with OpenSSL 3.0 or newer. Older RSA vault backups still need the matching P12 and its recovery secret. If you choose **Upgrade to 24-word phrase**, save the new phrase before confirming, then back up the vault again when the upgrade finishes. Settings shows the previous recovery password separately. See [the recovery procedure](website/pages/recovery.md).

Give each keyring and keystore a distinct filename. If two devices create different files called `work.pfx`, sync can replace the active copy on either device. Open **Settings → Replaced Versions** on the affected device to find the previous copy. You can restore it or enter your master password to export it. If the original path was too long to record, **Restore** is unavailable — export the copy and replace the file yourself. These preserved copies stay on that device and are excluded from sync.

### On the wire

For the technically curious: sync data moves over mutual TLS on port 2323 — client certificates required, TLS 1.3 preferred with 1.2 permitted, both ends pinned to the SHA-256 fingerprint of the peer's identity public key (SPKI). Inside that channel, upgraded pairings use X25519 + ML-KEM-768 hybrid encryption and require an ML-DSA-65 signature, with both peer keys pinned during the ceremony. Legacy pairings fetch the peer's hybrid key over mutual TLS and can exchange unsigned or signed hybrid payloads. To pin the post-quantum keys and require signatures, choose **Upgrade pairing security** under **Settings → Manage Paired Devices**. If a pairing needs re-verification, sync is paused until you **Re-verify pairing**. The transport identity itself is RSA-2048 and is **not** quantum-resistant; the payload sealing is what covers harvest-now-decrypt-later.

The pairing port (2324) is plaintext **by design**: the safety number or the pairing code authenticates a pairing, not the channel. The listener opens when you enter **Manage Paired Devices** and closes when you leave it. It serves public identity material and exposes no vault data. The identity-bundle exchange is rate-limited and caps bundles at 16 KiB. A separate legacy public-key download endpoint remains available on the same port.

### How conflicts resolve

Honest answers, because this is where sync tools usually hand-wave:

- **Deleting an entry sticks, and beats a conflicting edit.** A deleted entry leaves a tombstone behind, so the deletion travels with the next sync instead of being undone by it — delete on device A, sync with B, and it is gone on both. If the other device edited the same entry in the meantime, the deletion still wins, whatever the two clocks say; there is no undelete, so re-adding the entry is the way back. Tombstones are dropped after 90 days, so a device that has been out of contact for longer than that can still bring an entry back when it finally syncs. Deleting a **PGP key or keystore** does not propagate — that is file-level sync, see below.
- **Password entries merge by UUID.** Every entry on either device survives, unless one of them deleted it. One exception: two old entries without a UUID that have the same name and username get the same one, and a merge keeps only one of them. Until you separate such a pair, both rows also open the same one of the two. The [sync page](https://fluxxion82.github.io/passman/sync/#separate-two-old-entries-with-the-same-name-and-username) has the steps; do them before the next sync.
- **Same entry edited on both devices:** the copy with the newer modification time wins for the credential fields. The two activity histories are combined and the earliest known creation date is kept. Timestamps are raw device clocks, so a device with a skewed clock consistently wins (or loses); on a tie the local copy stays.
- **Renames are safe** for entries created by current builds. An entry old enough to have no UUID gets one from its name and username when Passman first reads it. If those already differ between devices, the two copies can show up as separate entries after sync — delete the extra. Once assigned, the UUID survives a rename.
- **PGP keys and keystores sync as whole files.** If the same filename has different contents, Passman saves the local version before installing the incoming one, regardless of timestamp. Restoring a saved version preserves the file it replaces. Files found on only one device are kept. To delete a file from both devices, delete it on each one.

(The Merge / Overwrite / Discard received vaults dialog belongs to the one-way **Settings → Transfer Passwords** flow, not to sync — sync never prompts.)

### Troubleshooting

Open **Settings → Sync Activity** to see what this device tried to sync, with whom, and how it ended. Failed syncs include the reason. The examples below use `Laptop` and `Desk` as device names and `192.168.1.20` as an address. Where an error says "Trusted Devices", the item in Settings is called **Manage Paired Devices**.

| Symptom | Likely cause / fix |
| --- | --- |
| "Couldn't reach the other device. Make sure it's awake and tap Sync on it too." | Tap sync on both devices before the countdown runs out. If the peer has moved, tap **Devices** and edit its address. |
| "Could not reach 192.168.1.20. The peer's IP may have changed." | Check the address shown on the peer's **Manage Paired Devices** screen and update it in **Sync with device**. |
| "'Laptop' isn't on this network. Its saved addresses belong to a different one - bring both devices onto the same Wi-Fi, then tap Sync on both. If you're on guest or public Wi-Fi, it may block devices from reaching each other." | Check which network each device is on and whether the peer has a new address. |
| "'Laptop' answered but refused the secure connection (2 address(es) tried). Check both devices' clocks are correct, then re-pair 'Laptop' from Settings > Trusted Devices." | Check the clocks and make sure you're pairing with the intended device before confirming a new identity. |
| "The same device was paired more than once ('Laptop', 'Desk'). In Settings > Trusted Devices, remove all but one of these pairings, then tap Sync again." | The two names have the same pinned public key. Keep one pairing under **Settings → Manage Paired Devices** and remove the other. |
| "Reached 192.168.1.20 and pushed, but lost the connection before the pull confirmed it. Your data may already be on the peer." | The push succeeded. Check the peer before assuming nothing arrived, then retry with both apps open. |
| Operation not permitted | The peer has disabled that artifact. Ask it to enable the corresponding checkbox under **Allowed sync** on your device's card. |
| Nothing happens at all | Firewall blocking port 2323, or the access point isolates clients (common on guest Wi-Fi). Put both devices on the same normal LAN, and check both run the same app version. |

### Known limits

- Manual only — no background or scheduled sync, and each artifact syncs separately.
- Deleted entries stay deleted for 90 days (see above); deleted PGP keys and keystores still resurrect — delete those on both devices.
- Whole-artifact transfers, no deltas.
- Incoming PGP and keystore bundles are limited to 1,024 entries and 50 MiB of uncompressed data.
- **Older vault copies can still use RSA.** Retained files and `.bak` can contain RSA-protected content until replaced or removed. Review retained files in **Settings → Remove older vault copies**. After conversion, going back to an older version requires a full backup made before the update.
- Both devices must run the same build; cross-version sync is unsupported. A build old enough to predate entry history will drop the tombstone on a deleted entry and sync it back alive.
- **PGP key algorithms are part of that.** Keys can be created with RSA (3072 or 4096 bits) or one of the
  elliptic-curve options (Ed25519 + Curve25519, NIST ECDSA + ECDH, Ed25519 + X25519, Ed448 + X448).
  Sync copies the keyring files as files, even if the receiving build cannot read the algorithms in
  them. A build that predates an algorithm may fail to list such a key or read only part of its
  keyring. Recent builds tell you the algorithm is unsupported when you try to import, export or
  unlock such a key. If you sync keys between devices, create them with an algorithm both builds know, or update
  both devices first. RSA and Ed25519 + Curve25519 are the safest choices for interoperating
  with other OpenPGP software; the RFC 9580 codepoints (Ed25519 + X25519, Ed448 + X448) are newer
  than many implementations support.
- Conflict resolution trusts device wall clocks.
- Designed for a LAN. Passman connects directly to saved addresses and will try a routed address even when it falls outside the local subnet. You can edit an address without re-pairing.

## PGP tools

Open a key under **PGP Tools** and tap **Tools**. You can **Encrypt**, **Decrypt**, **Sign** or **Verify** with **Text** or **File** selected. Decrypting needs the secret key, and signing needs a secret key capable of signing.

Passman 1.0.8 reads and uses version 4 ML-KEM-768+X25519 encryption subkeys. Only messages encrypted to an ML-KEM subkey have post-quantum protection. Import a key that already has such a subkey to use it. New keys and subkeys use classical algorithms, with P-384 the default for NIST key creation. **Export private key…** writes a fresh copy of the selected secret ring, still protected by its passphrase.

To encrypt a message for somebody else and sign it yourself, open **their** public key, choose **Encrypt** and tick **Also sign**. Choose your signing key under **Sign with** and enter its passphrase. The recipient and signer are separate choices. After a successful **Encrypt & sign**, Passman remembers the signer for your account on this device only — that preference does not travel with the keyrings when you sync.

**Sign** produces a clear-signed message. To check one, open the signer's key, choose **Verify** and paste the message or select the signed file. On success you see the signed text, the signer's primary fingerprint and the signing key ID. A name on the key is labelled as unverified. Passman refuses non-blank text outside the signed block and shows only the signed text as the verified output.

**Decrypt** on its own will read a signed message without checking the signature. It tells you "Signature present, not verified." and shows the claimed signer key ID if one is available. Tick **Also verify signature** if you want the signature checked before you get the output. If the sender's key is missing, Passman tells you which key ID it couldn't find and suggests importing the sender's public key or using **Decrypt** to read the message unverified. A revoked signing key gives you "The key that signed this message has been revoked." A key that had already expired at signing time gives you "The key that signed this message had expired when it was signed." An expired signature has its own error: "This signature has expired."

## Building

```bash
git clone --recurse-submodules https://github.com/fluxxion82/passman.git
cd passman
./gradlew :apps:droid:assembleDebug   # Android app
./gradlew :apps:desk:run              # Desktop app
./gradlew projectTest                 # JVM tests across modules
./gradlew -PpgpInterop=true :data:pgp:gpgInteropTest   # GnuPG interoperability
```

CI builds with JDK 17, and that's the supported choice. For Android, install SDK platform `platforms;android-37.2`. `--recurse-submodules` matters: [`k2k`](https://github.com/fluxxion82/k2k), the LAN transfer library, lives in its own repo because it is a standalone Apache-2.0 library usable outside this project. If you already cloned without it, `git submodule update --init` fixes things.

The last command exchanges signed and encrypted messages with GnuPG and needs both `gpg` and `gpgconf` on your path. The interoperability tests are excluded from the ordinary PGP JVM test run. `-PpgpInterop=true` registers the separate task, which CI runs in its own `gpg-interop` job.

## Repository layout

```
apps/droid              Android app
apps/desk               Desktop app (Compose for Desktop)
iosdi                   iOS DI module (port in progress)
presentation/screens    Compose screens
presentation/design     Design system
presentation/viewmodel  ViewModels — depend on domain, never on data/*
presentation/viewvo     View value objects
domain                  Use-cases, models, repository contracts
data/*                  crypto, pgp, keystore, cache, repo, local/platform
logging/*               expect/actual logger
build-logic             Included build: the passman.* convention plugins
k2k                     Submodule — LAN transfer library (Apache-2.0)
```

## Reporting security issues

See [SECURITY.md](SECURITY.md). Please do not open public issues for vulnerabilities.

## License

Passman is licensed under the [GNU Affero General Public License v3.0](LICENSE).

The `k2k` submodule is licensed separately under Apache-2.0. Bundled third-party assets are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
