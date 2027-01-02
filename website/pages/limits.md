# Known limits

The honest list of what the current app does not do, or does only partly. Where there is a workaround, it is here.

## Sync

- **Manual only.** Start sync on both devices within the countdown. Passwords, PGP keys, and keystores each have their own session. The countdown is normally 60 seconds. If Passman can tell that none of your saved peer addresses is on a local network this device is connected to, you have 10 seconds and it still tries those addresses. **Receive** in **Settings** → **Transfer Passwords** also opens the data listener.
- **Whole-artifact transfers**, never deltas.
- **Same version on both devices.** Cross-version sync is unsupported, and Passman does not check version equality before syncing. An older build re-serialises only the fields it knows. If its copy wins a merge, fields it never knew can be silently dropped. A build old enough to predate entry history can drop deletion records and sync deleted entries back alive. PGP sync copies keyring files even if the receiving build cannot read their algorithms. It may then fail to list or use those keys.
- **Credential fields merge together.** Entries match by UUID. For two live copies, the newer modification time (`dateCreated`) wins for the name, username, password, website, notes, TOTP seed, and custom fields. Passman keeps the local fields on a tie. Concurrent edits to different fields keep only one side's changes, and a skewed clock can decide which. Passman combines activity histories, keeps up to 20 records with deletions taking priority, and retains the earliest known creation time (`createdAt`). A legacy entry without a UUID gets one derived from its name and username when read. If those differ across devices before the UUID is saved, the entry can appear twice. A saved UUID survives a rename.
- **Deleted entries stay deleted for 90 days.** Deletion wins over an edit regardless of the devices' clocks. Once the deletion record ages out, a peer still holding the live entry can bring it back.
- **Deleted PGP keys and keystores can come back.** File sync has no deletion records. Delete these files on both devices. Sync compares paths relative to the artifact directory, skips identical files, and moves a differing local version into the sibling `.conflicts` directory before replacing it.
- **Bundle limits.** An incoming PGP or keystore bundle can contain up to 1,024 entries and 50 MiB of uncompressed data. The pairing listener on port 2324 caps bundles at 16 KiB and allows eight bundle requests per 60 seconds per listener. The legacy public-key download endpoint, `/download/publicKey`, is on the same port.
- **Designed for a LAN.** Passman connects directly to the paired device. There is no relay or NAT traversal service. A routed address can work if your network makes it reachable.
- **No discovery.** Sync tries the saved address first, then up to four addresses where a sync completed, most recent first. To change an address, open **Sync with device**, tap the pencil next to the device (**Edit address for `<name>`**), enter the new address, and tap **Save**. **Devices** on a sync error opens the same chooser. Editing the address keeps your pairing and pinned keys.
- **Both devices must be on a network that allows peers to talk.** Guest Wi-Fi with client isolation defeats it.

## Backup and recovery

- **A second device is not a backup.** A paired device holds the entries, PGP rings and user keystores you synced to it, not this device's keys. Keep a separate copy of this device's vault and recovery material.
- **No escrow.** Losing `keyring.pmk` makes the device's protected identity and sync keys unavailable. If you forget the login password, a valid biometric enrolment can still unlock the profile on that device. To open a current vault outside Passman, keep the vault file and its recovery phrase or password. An older RSA CMS copy still needs the matching P12.
- **Moving to a new machine.** The encrypted login verifier lives outside the data directory. Create a profile on the new machine, pair it with the old one, and sync each artifact you want to move. You can read the current vault file with OpenSSL 3.0 or newer if you have its recovery secret. See [Backup & restore](backup.md#a-new-machine).
- **Android keeps the vault and recovery files in app-private storage.** Passman can display or copy the recovery secret and sync your entries, but it has no Android export for the raw vault or recovery files. Android app backup is disabled and the extraction rules exclude app data from cloud backup and device transfer. A paired desktop can hold a synced copy and has its own recovery files.
- **PGP and keystore recovery.** Back up their files and keep the passwords or passphrases that protect them. The vault recovery phrase protects the vault.

## Cryptography

- **Vault files.** The current CMS format uses AES-256-GCM with a content key wrapped under a key derived from the recovery phrase or password. The phrase and file together open the vault. The `.bak` and older copies can still use RSA until replaced or removed. See the [Security model](security.md#the-vault-at-rest).
- **Transport identity is RSA-2048.** The TLS identity uses classical cryptography. Current pairings use signed hybrid encryption on the payload itself.
- **Legacy pairings.** With **Legacy transport pin**, Passman fetches the peer's hybrid key over pinned mutual TLS before pushing a hybrid-encrypted payload. It signs the push when the peer supports signatures and accepts unsigned or signed hybrid payloads. **Upgrade pairing security** pins the peer's post-quantum keys and makes ML-DSA signatures mandatory. When a pairing is marked **Re-verification needed — sync is paused until the safety number is re-confirmed**, use **Re-verify pairing** before trying to sync.
- **OpenPGP.** Only messages encrypted to an ML-KEM subkey have post-quantum protection. Passman 1.0.8 reads and uses version 4 ML-KEM-768+X25519 encryption subkeys. Its key and subkey creation choices use classical algorithms. A classical recipient on the same message still provides a classical way to open it.
- **Memory hygiene is best-effort** on the JVM.
- **TOTP imports accept SHA-1 only.** You can enter a raw Base32 secret or an `otpauth://totp/` URI. A URI can specify 6–8 digits and a positive period, with defaults of 6 digits and 30 seconds. Passman refuses HOTP and setup codes that specify SHA-256 or SHA-512.

## Platform

- **Biometric unlock.** Android needs an enrolled strong biometric. On macOS you need Touch ID and a build that can use the Secure Enclave key. Passman offers biometric unlock on those platforms only.
- **Screenshots are blocked on Android only.** The desktop app leaves the window visible to screenshot and screen-sharing tools.
- **Clipboard clearing is best-effort.** Clipboard managers and history are outside Passman's control.
- **Linux downloads.** The published 1.0.8 Linux package is an ARM64 `.deb`. The desktop build packages a `.deb` for the architecture it runs on, so build from source for another architecture. See [Build from source](install.md#build-from-source).
- **iOS is unsupported.** Some shared modules declare iOS targets. There is no iOS app with working vault and LAN sync support.
- **No browser extension.** Copy and paste, with the expiring clipboard.

## Project

- **No independent security audit.** One maintainer, alpha software. Send security reports through the private channel in [SECURITY.md](https://github.com/fluxxion82/passman/blob/main/SECURITY.md).
- **Only the latest release is supported.**
