# Security model

Passman is a local-only password manager. Your account and vault live on your devices. Devices open temporary listeners for direct pairing, sync, and password transfer. Passman has no hosted account service, cloud vault, or key escrow. This page describes the source for 1.0.8. See [known limitations](#known-limitations) for the limits of the current design.

!!! warning
    The project's [security policy](https://github.com/fluxxion82/passman/blob/main/SECURITY.md) says the code has **not** had an independent security audit.

## One password, one memory-hard derivation

Your login password gates the **device keyring** through a memory-hard derivation. The keyring protects the app's device secrets. PGP secret keys and keystores you create use their own passphrases. The vault uses a generated recovery secret, and the keyring protects a copy of that secret for in-app use.

```text
login password
   │ Argon2id (64 MiB, t=3, p=1)
   ▼
wrap key ──unwraps──▶ keyring.pmk ──▶ Device Master Key (32 random bytes)
                                          │
                                          │ HKDF-SHA256, one fixed label per purpose
                                          ▼
        ┌──────────────┬──────────────┬──────────────┬──────────────────┬──────────────────┐
  recovery record   hybrid.key     mldsa.key    .pfx password    staged-vault wrap   (per purpose)
```

- **Argon2id** version 1.3 defaults to 64 MiB of memory, 3 iterations, parallelism 1, a 48-byte random salt, and a 32-byte output. A normal login with a current credential and keyring uses two derivations, one to verify the stored credential and one to unwrap the keyring.
- The **Device Master Key** is 32 random bytes wrapped under AES-256-GCM in `keyring.pmk`. The file header, including the declared Argon2id costs and the salt, is authenticated as associated data. Editing those parameters causes the keyring to fail authentication. Passman rejects header costs outside the accepted ranges before deriving a key. Those ranges are 19–256 MiB of memory, 2–64 iterations, and parallelism 1–16.
- HKDF-SHA256 uses a fixed label for each purpose and the salt `passman-keyring-v1`. The labels in the diagram, from left to right, are `passman/keyfile/recovery-password/v1`, `passman/keyfile/hybrid/v1`, `passman/keyfile/mldsa/v1`, `passman/pkcs12-password/v1`, and `passman/vault-wrap/v1`.
- **Changing your password replaces the login credential and rewraps the same Device Master Key.** The new wrapping is staged in `keyring.pmk.next` before becoming `keyring.pmk`. The existing vault and dependent key files still work with the same Device Master Key. Passman also attempts to retire any biometric enrolment for the old password.
- Accounts that predate Argon2id used PBKDF2-HMAC-SHA256 with a default of 130,000 iterations for the login credential. After verifying a legacy credential, Passman attempts to store a replacement hash using the current Argon2id settings.

## The vault at rest

The live vault is one file per profile, `database/<hash>_encrypted_passman.database`, where `<hash>` is the decimal value of the username's `hashCode()`. A saved vault contains a JSON array of entries with names, usernames, passwords, websites, notes, TOTP seeds, custom fields, timestamps, and per-entry history. A freshly created vault can have an empty plaintext payload.

The current file is DER-encoded CMS `AuthEnvelopedData`. It holds one `KEKRecipientInfo` with the key identifier `passman-vault-v1`. That recipient uses AES-256 key wrap to protect a fresh content key. The content uses AES-256-GCM with a 12-byte nonce and a 16-byte authentication tag.

After login, a Device Master Key subkey opens the sealed recovery record, `portable-recovery.pmk`. Passman records the secret in version 3 of that record before publishing a vault in the current format. Passman derives the 32-byte key-encryption key with HKDF-SHA256 from the recovery secret's exact UTF-8 bytes, salt `passman-vault-v1` and info `aes-256-wrap`. AES key wrap checks the content key and GCM authenticates the vault contents. New profiles use a 24-word English BIP39 phrase generated from 256 bits of entropy. Profiles created before phrase support can still use a generated Base64URL recovery password.

Normal saves seal a fresh envelope and reopen it to verify it before publishing. Passman syncs the temporary file to disk and uses atomic replacement where the filesystem supports it. It keeps a best-effort previous copy alongside the live file with the suffix `.bak`.

**What opens a copy of the vault.** Anyone with the phrase and the vault file can open it. Save them separately. A current vault also opens with OpenSSL 3.0 or newer and its matching recovery secret. See [Decrypt outside the app](recovery.md).

**Older copies.** An older RSA CMS vault uses RSA-3072 with PKCS#1 v1.5 key transport, AES-256-CBC and an inner RSA signature. It still needs the matching recovery P12 and its password or phrase. Passman checks the P12 certificate against its stored pin before verifying the signature. The `.bak` and older copies kept during conversion or overwrite can still contain RSA-protected vaults until replaced or removed. Open **Settings** → **Remove older vault copies** to review retained copies. Saving an entry normally replaces `.bak`. Opening the password list and upgrading the phrase leave `.bak` in place.

**Transitional formats.** Passman still reads older local vault formats, including suite 2, which uses RSA-OAEP-wrapped AES-GCM. A conversion from the RSA CMS format always keeps a copy of the original first. For the older app-specific formats Passman keeps one original, in `.premigration.v2`. If that file already exists, a later conversion from such a format leaves it alone and keeps no second copy. An inbound push first seals a staged vault in suite 5, using AES-256-GCM and a vault root key wrapped under a Device Master Key subkey. If the staged copy becomes the live file directly, the live file remains in suite 5 until Passman converts it. Opening the password list can convert the file when Passman can lock it across processes. A later save can also convert it.

## Where keys live

Per-profile files under `keystore/<user>/` in the [data directory](install.md#where-your-data-lives):

| File | Contents | Protected by |
| --- | --- | --- |
| `keyring.pmk` | The wrapped Device Master Key | Argon2id over the login password |
| `portable-recovery.pmk` | The current recovery secret and, when present, the previous password and legacy certificate pin | AES-256-GCM under an HKDF subkey of the DMK |
| `<user>.recovery.p12` | Legacy RSA-3072 recovery key and certificate | PKCS#12, opened with the original recovery secret |
| `<user>.recovery.crt` | Exported recovery certificate | Public. The sealed record pins the SHA-256 fingerprint of the full certificate, and Passman checks the certificate loaded from the P12. |
| `<user>.pfx` | PKCS#12 sync identity, RSA-2048 TLS key pair | A 256-bit password derived from the DMK |
| `hybrid.key` | X25519 + ML-KEM-768 private keys | AES-256-GCM under an HKDF subkey of the DMK |
| `mldsa.key` | ML-DSA-65 private seed | AES-256-GCM under an HKDF subkey of the DMK |

- The `.pfx` password encodes 32 bytes derived with HKDF. The identity store uses a reduced-cost PKCS#12 writer with PBES2, PBKDF2-HMAC-SHA256 and AES-256-CBC at 2,048 iterations. Legacy recovery P12 files also used that writer with generated passwords. The keystore tools use the regular PKCS#12 writer for stores you create with a typed password.
- Passman sets owner-only permissions on key-bearing files where supported. It uses temporary files, flushes them to disk, and prefers atomic replacement for keyring updates. It creates the first keyring exclusively so two racing logins use a single Device Master Key.
- The files in the table are ordinary files you can back up. Passman uses platform key storage to protect the encryption key for its preferences.
    - **Android.** App-private preferences such as login credentials and paired devices are encrypted with an AES-256-GCM key generated in and non-exportable from the Android Keystore. Values get a fresh IV per write. Passman encodes preference names deterministically so it can look them up. It sets `FLAG_SECURE` to block screenshots and screen recording.
    - **Desktop.** Encrypted values are in Java Preferences. The encryption key lives in the operating system credential store, which is macOS Keychain, Windows Credential Manager, or Linux Secret Service.
- **Biometric unlock** seals a copy of the login password to a biometric-gated key in the Android Keystore or, on supported Macs with Touch ID, the Secure Enclave. Changing which biometrics are enrolled invalidates that key. Passman retires an enrolment if the recovered password no longer passes the local credential check.

**Back up `keystore/<user>/` together with the vault.** If you lose every usable copy of the wrapped Device Master Key, the correct login password alone can't recover this device's sync identity or post-quantum keys. You can still open a current vault backup with its recovery phrase or password. Older RSA CMS backups also need their matching P12.

## Pairing two devices

Pairing requires your confirmation on each device. The sync listener refuses unpaired devices. See [Pairing](pairing.md) for the walkthrough.

1. Opening **Manage Paired Devices** starts a plain HTTP listener on TCP port 2324 while the **Manage paired devices** screen is open. `k2k` caps identity bundles at 16 KiB and allows 8 bundle requests (GET and POST combined) per 60 seconds per listener. The legacy `GET /download/publicKey` endpoint is on the same port and serves the RSA public key outside that bundle limit. The listener handles only public identity exchange.
2. The devices exchange identity bundles with the RSA-2048 TLS public key (SPKI), the hybrid public key (32 bytes for X25519 and 1,184 for ML-KEM-768), the 1,952-byte ML-DSA-65 public key, and a capability bitfield. The display name is local to the pairing record.
3. You verify the exchange with a pairing code or by comparing a safety number.
    - **The safety number.** Choose **Enter address manually**, compare the 60 digits shown on both devices, and tick each of the four rows. The number is two independent 30-digit halves, one per device. Each half is derived from `SHA-256("passman-device-safety-half-v2" ‖ SHA-256(bundle))` for that device's canonical bundle alone. See [What the safety number is](pairing.md#what-the-safety-number-is) for the exact format. **Check safety number** on a saved pairing shows the same number again, computed from the digest stored when you paired.
    - **The pairing-code proof.** Use **Scan QR** where camera scanning is supported (Android), or tap **Copy code** on one device and **Enter address manually** on the other to reach the entry field. Paste the code into **Peer address or pairing code** and tap **Start pairing**. The code carries a fresh nonce and the displaying device's bundle digest. The device reading the code checks that digest and sends an HMAC-SHA256 proof over both canonical bundles, keyed by the nonce. The displaying device checks the proof in constant time and consumes the nonce on success. If that proof fails, the device showing the QR code displays "Pairing failed" with **Show QR again** and **Enter address manually**. Show the code again and scan the new one.
4. Tap **Confirm pairing** on each device to save its own record. Cancelling on one device leaves any confirmation already made on the other in place. Each device stores the SHA-256 hash of the peer's encoded RSA public key (SPKI) as its TLS pin, the hybrid and ML-DSA public keys, and the digest of the canonical bundle. The confirmation is bound to the account and session that began the exchange.

The exchange runs in plaintext. Scanning or pasting the code or comparing the number lets you verify the keys before pinning them. Confirming a pairing replaces any record with the same name or the same TLS key. If both match different records, the replacement keeps only the permissions common to both. A same-name replacement with a different key keeps the name's permissions, and a same-key pairing under a different name keeps that device's permissions. Only records with the same TLS key carry over successful-address history and the last sync time. To remove a pairing, confirm **Remove** in **Remove device?**.

The card shows **Legacy transport pin** for older pairings that fetch the peer's hybrid key over pinned TLS and accept unsigned or signed hybrid payloads. **Upgrade pairing security** lets you pin the peer's post-quantum keys and require ML-DSA signatures. **Re-verification needed — sync is paused until the safety number is re-confirmed** means sync is paused both ways until you complete **Re-verify pairing**. **Post-quantum signed sync** means sync requires hybrid encryption and signatures under the pinned keys. Only a newly confirmed pairing ceremony establishes that requirement.

## What sync does on the wire

**Discovery.** Passman uses saved addresses and sends no discovery broadcasts. Sync tries the saved address first, then up to four addresses from completed syncs, most recent first. If Passman can identify your local network and none of the addresses is on it, the countdown is 10 seconds instead of 60. Routed addresses can still work, so Passman tries them. To change the saved address, open **Sync with device**, select the pencil (**Edit address for &lt;name&gt;**), enter the new address, and tap **Save**. **Devices** on a sync error opens the same chooser. Editing an address leaves the pins in place, and a completed sync is what adds that address to the history.

**Transport over mutual TLS on TCP port 2323.** Each device presents its self-signed RSA-2048 certificate. The server requires a client certificate whose SPKI SHA-256 matches a paired device. The client checks the server against its stored pin. The listener supports TLS 1.3 and 1.2, requires TLS, and accepts only paired devices. It runs during sync or while **Receive** is on under **Settings** → **Transfer Passwords**.

**Payload sealing inside TLS.** Passman also encrypts each transferred artifact as an application-layer envelope.

- **Upgraded pairings** seal the payload with AES-256-GCM using a key derived by HKDF-SHA256 from a fresh ephemeral X25519 agreement and a fresh ML-KEM-768 encapsulation. Passman encrypts to the pinned hybrid recipient key and requires an ML-DSA-65 signature over the envelope transcript that verifies against the pinned signing key. It rejects unsigned envelopes or signatures under another key before staging or installing the artifact.
- **Legacy pairings** use hybrid encryption on sends. A push fetches the peer's hybrid key over pinned mutual TLS and signs when both devices support signing. A pull includes the caller's hybrid public key over the same protected channel. Legacy pairings accept unsigned or signed hybrid payloads. They do not require a signature from a pairing-pinned ML-DSA key. All pairings reject RSA sync envelopes.

**Per-device authorisation.** A new pairing allows all three artifact types. After pairing, change the **Allowed sync** checkboxes (**Passwords**, **PGP**, **Keystore**) on the other device's card. The receiving device checks these permissions on each artifact request, on top of the TLS pin. Set them on each device where you want to restrict what the other can sync.

**Staging and merge.** An inbound push is checked and staged under `database/tmp` with this device's own vault sealing. A pull merges into the local vault directly. Password merges match by UUID. Of two live copies, the newer `dateCreated` supplies the name, username, password, website, notes, TOTP seed and custom fields. A tie keeps the local fields. Passman combines both activity histories, keeping up to 20 records with deletions kept first, and keeps the earliest known `createdAt`. A deletion beats an edit regardless of the clocks. Tombstones are pruned once older than 90 days. Legacy rows without a UUID derive one from the entry name and username when first read, so rows with different names or usernames can show up twice. Once saved, the UUID survives a rename. See [Syncing](sync.md#how-password-entries-merge).

PGP and keystore bundles are limited to 1,024 entries and 50 MiB of uncompressed data on receipt. Passman compares files by their relative paths, skips identical files, and moves a displaced version to the `.conflicts` sibling directory before installing a different file. Sync copies a PGP ring even if your build can't read its algorithm. The ring may be missing from the list or unusable in that build.

**What a passive observer sees.** The addresses, ports, timing, and approximate payload sizes are visible. During pairing the public identity bundles are visible too. During sync TLS encrypts the traffic, and upgraded pairings use the independently pinned hybrid and signing keys at the payload layer. A full TLS 1.2 handshake can expose the public certificates. The transport identity uses classical RSA-2048.

## Login rate limiting, and why it is in memory

You can fail five times before the unlock screen makes you wait. The fifth consecutive failure starts a 30-second cooldown before the next attempt. Each further failure doubles the cooldown, up to five minutes. If you try again during the cooldown the app shows "Too many failed attempts. Try again in &lt;n&gt;s". A successful login resets it. The state is held in memory and resets when the app process restarts.

That looks like a bug until you consider who it is for. Someone who has copied `keyring.pmk` does not type guesses into the unlock screen; they run Argon2id offline, where no app-side counter exists at all. The real brute-force defence is the Argon2id cost on the file itself, which for new keyrings is the 64 MiB, three-iteration default. The cooldown's only job is to keep the unlock screen from being a free guessing oracle for someone briefly holding your unlocked device.

## TOTP

TOTP secrets live inside the vault JSON and are encrypted, synced, and merged like passwords. Code generation is a self-contained RFC 6238 / RFC 4226 implementation in Kotlin. It uses 6 to 8 digits and defaults to a 30-second period. Passman accepts raw Base32 seeds or `otpauth://totp/` imports with the default algorithm or an explicit `SHA1`. It rejects other algorithms.

## OpenPGP

Separate from the vault, Passman manages OpenPGP keyrings with Bouncy Castle for encrypting and signing files and text. It encrypts messages with AES-256 and an integrity-protected packet. **Sign** and **Encrypt & sign** use SHA-512 for message signatures. Passman generates classical version 4 OpenPGP keys and protects generated secret keys with AES-256 under an iterated-and-salted S2K over SHA-256 at the maximum encoded count. Imported keyrings can retain the packet versions and protection they already use. NIST key creation defaults to P-384.

Only messages encrypted to an ML-KEM encryption subkey have post-quantum OpenPGP protection. Passman 1.0.8 reads and uses version 4 ML-KEM-768+X25519 encryption subkeys under version 4 primary keys. It prefers an eligible ML-KEM subkey and otherwise uses an eligible classical encryption key. Creation in 1.0.8 is limited to classical keys and subkeys. A message with an additional classical recipient can still be opened with that recipient's key.

## What Passman does not do

- **No hosted accounts or storage.** Your profile and vault live on your devices.
- **No telemetry, analytics, or crash reporting.** No such SDKs, no such network calls.
- **No automatic update checks or version pings.** The app's peer traffic uses the pairing and data listeners described above. **Privacy Policy** opens an external page when you select it.
- **No background sync.** User action opens the data listener. A paired sender can push passwords while the receiver is already in **Receive** mode.

## Known limitations

In rough order of how much they matter. The full list with workarounds is on the [Known limits](limits.md) page.

- **Older vault copies can still use RSA.** A converted profile can have RSA-protected copies in `.bak`, retained files and backups.
- **Transport identity is RSA-2048.** Upgraded pairings separately require hybrid encryption and signatures using the post-quantum keys pinned at pairing.
- **Legacy pairings accept unsigned or signed hybrid payloads.** Upgrading makes pairing-pinned ML-DSA signatures mandatory.
- **A compromised paired device is a standing read capability** for whatever it is allowed to sync, while your vault is unlocked. Removing it stops future syncs; it cannot revoke what it already copied.
- **Merge takes credential fields from a single copy.** If you edit different credential fields on two devices, the winning copy supplies all of those fields. Activity history and creation time merge separately as described above.
- **Cross-version sync is unsupported.** Run the same app version on both devices. Passman doesn't check versions before syncing, so an older build that predates entry history can drop the deletion record and sync the deleted entry back as live.
- **Memory hygiene is best-effort.** Passman wipes the key buffers it owns. Immutable strings and provider-held key objects are outside its control and can't be wiped by the app.
- **Clipboard clearing is best-effort.** **Clear Copied Passwords** is enabled by default and clears copied passwords after 30 seconds if the app still owns the clipboard copy. Desktop also tries to clear a still-pending copied password when the window closes or the app quits. OS clipboard history is outside Passman's control.
- **Screenshots are blocked on Android only.**
- **Losing every usable keyring copy locks you out of this device's sync identity and post-quantum keys.** To open a current vault independently, keep its vault file and recovery secret.
- **iOS is not yet supported.**

## Reporting a vulnerability

Please do not open a public issue for a security report. Email the address in the project's [security policy](https://github.com/fluxxion82/passman/blob/main/SECURITY.md) to report a vulnerability privately. The policy asks you to allow a reasonable window for a fix before disclosure. The project is maintained by one person.
