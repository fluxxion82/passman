# Known limits

The honest list. Some of these are design decisions that will not change; some are tracked work. Where there is a workaround, it is here.

## Sync

- **Manual only.** No background or scheduled sync. Each artifact (passwords, PGP keys, keystores) syncs separately, and both devices have to tap within 60 seconds of each other.
- **Whole-artifact transfers**, never deltas.
- **Same build on both devices.** Cross-version sync is unsupported. A peer on an older build re-serialises only the fields it knows, and if its copy wins a merge, fields it never knew are silently dropped. A build old enough to predate entry history drops deletion records and syncs deleted entries back alive.
- **Merge is whole-entry**, newest wins, on device wall clocks. Concurrent edits to different fields of one entry keep only one side's changes. A device with a skewed clock consistently wins or loses.
- **Deleted entries stay deleted for 90 days.** A device out of contact for longer can bring an entry back.
- **Deleted PGP keys and keystores come back.** File-level sync has no deletion records; delete on both devices.
- **LAN only.** No relay, no internet sync. Nothing crosses a NAT unless you build the network path yourself.
- **No discovery.** Addresses are typed, scanned, or remembered from earlier syncs. A first visit to a new network needs a re-pair under the same device name.
- **Both devices must be on a network that allows peers to talk.** Guest Wi-Fi with client isolation defeats it.

## Backup and recovery

- **A second device is not a backup.** It holds your entries, not this device's keys.
- **No escrow.** Lose `keyring.pmk` or forget the login password and the sync identity and post-quantum keys are gone. The vault survives only if you saved the 24-word recovery phrase.
- **Copying the data directory to a new machine is not a restore.** The login credential lives in the OS preference store. Move by pairing and syncing, or read the vault with OpenSSL. See [Backup & restore](backup.md#a-new-machine).
- **Android files cannot leave the phone.** No export of the raw vault or recovery files without a rooted device. Keep a desktop paired.
- **The recovery phrase opens the vault, not the PGP keys or keystores.** Those are protected by the passphrases you gave them, and their files have to be backed up as files.

## Cryptography

- **The CMS vault profile** uses RSA PKCS#1 v1.5 key transport and AES-256-CBC with integrity from the inner signature. No decryption oracle exists in the app, but RSA-OAEP with AES-GCM is the profile it should use, and moving to it is tracked. See the [Security model](security.md#the-vault-at-rest).
- **Transport identity is RSA-2048** and not quantum-resistant. The payload sealing is what covers recorded traffic. Revisited when post-quantum certificates are practical in stock TLS.
- **Legacy pairings** keep classical, unsigned sealing until you run **Upgrade pairing security**.
- **OpenPGP stays classical.** There is no post-quantum OpenPGP in BouncyCastle yet.
- **Memory hygiene is best-effort** on the JVM.
- **TOTP imports accept SHA-1 only.** SHA-256 and SHA-512 setup codes are refused rather than miscomputed.

## Platform

- **Biometric unlock:** Android and macOS with Touch ID only. Windows and Linux have no equivalent yet.
- **Screenshots are blocked on Android only.** Desktop operating systems offer no equivalent; treat screen-sharing with the vault open accordingly.
- **Clipboard clearing is best-effort.** Clipboard managers and history are outside Passman's control.
- **Linux builds are ARM64 Debian/Ubuntu only** for now. Other distributions build from source.
- **iOS is not yet supported.** The shared code compiles for iOS, but the keyring, vault cipher, and LAN transport have no iOS implementations.
- **No browser extension.** Copy and paste, with the expiring clipboard.

## Project

- **No independent security audit.** One maintainer, alpha software. Reports are welcome; see [SECURITY.md](https://github.com/fluxxion82/passman/blob/main/SECURITY.md).
- **Only the latest release is supported.**
