# Security model

Passman is a local-only password manager. There is no server, no account system, and no key escrow. Your vault lives on your devices, and the only network traffic the app produces is the device-to-device LAN sync described here. This page describes the cryptography as the code implements it in version 1.0.5, not as intended. Where the design has a known weak spot, it is listed under [known limitations](#known-limitations) rather than left out.

!!! warning
    The design is documented in detail, but the code has **not** had an independent security audit.

## One password, one memory-hard derivation

The login password is the only secret you know, so it is deliberately the only place a memory-hard key derivation runs. It unwraps a small **device keyring** file, and every other local secret hangs off that.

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

- **Argon2id** version 1.3 with 64 MiB of memory, 3 iterations, parallelism 1, a 48-byte random salt, and a 32-byte output. Exactly two derivations run per login: one to verify the stored credential, one to unwrap the keyring.
- The **Device Master Key** is 32 random bytes, not derived from the password. It is stored only inside `keyring.pmk`, wrapped under AES-256-GCM. The file header, including the declared Argon2id cost parameters and the salt, is bound as associated data, so rewriting the header to lower the work factor produces an authentication failure, not a cheaper key. Cost parameters read from disk are also clamped, with floors of 19 MiB and t=2 and ceilings of 256 MiB, t=64, p=16, so a tampered header can neither downgrade the derivation nor exhaust memory before the tag check.
- Per-purpose subkeys are derived with HKDF-SHA256 under fixed labels, so the key sealing the recovery record can never equal the key sealing a post-quantum key file.
- **Changing your password rewraps `keyring.pmk` and nothing else.** The Device Master Key does not rotate; the vault and every key file are byte-identical before and after.
- Accounts that predate Argon2id used PBKDF2-HMAC-SHA256 at 130,000 iterations for the login credential. They are re-hashed to the Argon2id parameters on the next successful login.

## The vault at rest

The vault is one file per profile, `database/<hash>_encrypted_passman.database`, where `<hash>` is derived from the username. Its plaintext is a JSON array of password entries: name, username, password, website, notes, TOTP seed, custom fields, timestamps, and per-entry history.

The file is a standard CMS envelope, addressed to a per-profile recovery certificate:

```text
CMS EnvelopedData
  recipient:  KeyTransRecipientInfo, RSA (PKCS#1 v1.5 key transport) to <user>.recovery.crt
  content:    AES-256-CBC
  └─ CMS SignedData
       signer:   SHA-256 with RSA (PKCS#1 v1.5), <user>.recovery.crt, attached content
       └─ JSON array of entries
```

How the app opens it, in order:

1. Login: Argon2id unwraps `keyring.pmk`, yielding the Device Master Key.
2. The HKDF subkey for the recovery record opens `portable-recovery.pmk`, an AES-256-GCM sealed record holding the recovery password and a SHA-256 pin of the recovery certificate.
3. The recovery password opens `<user>.recovery.p12`, a PKCS#12 file holding the RSA-3072 recovery key pair.
4. The private key opens the envelope; the signature is verified against the certificate pinned in step 2, never against whatever certificate the untrusted file carries.

Every write produces a fresh envelope. On disk the previous version is kept as `.bak`, and the write is temp-file + fsync + atomic rename.

**Why the vault alone cannot be attacked.** The recovery password is the 24-word phrase, 256 bits of generated entropy, so the P12 is not guessable at any work factor. An attacker who copies only the vault file has nothing to brute-force. To reach the entries they need either the phrase, or `keyring.pmk` plus the login password, and cracking the keyring costs one full Argon2id derivation per guess.

**Why a standard envelope.** The recovery phrase opens the vault with stock OpenSSL and nothing else. That is the [portable recovery](recovery.md) guarantee, and it is only possible because the vault is CMS rather than a private format.

**The CMS profile is a known limitation.** BouncyCastle's defaults give RSA PKCS#1 v1.5 key transport and AES-256-CBC without an AEAD tag; integrity comes from the inner signature, verified after decryption. PKCS#1 v1.5 key transport is only attackable through a decryption oracle, and Passman offers none: the vault is decrypted locally, by the owner, at login, and nothing on the network decrypts CMS. Still, RSA-OAEP with AES-GCM is the profile this should use, and moving to it is tracked. It would not change the recovery procedure beyond one flag.

**Transitional formats.** Two other envelopes still appear on disk. The pre-1.0 vault ("suite 2", RSA-OAEP-wrapped AES-GCM) is migrated on login and its ciphertext retained once as `.premigration.v2`, never deleted by the app. A vault written by an inbound sync is sealed as "suite 5", an AES-256-GCM envelope under an HKDF subkey of the Device Master Key, with the vault root key wrapped under a second GCM operation and the whole header bound as associated data; the next open converts it to the CMS envelope. Wire formats never persist to disk.

**There is no OpenPGP in the vault path.** Passman also ships an OpenPGP feature, but the vault is a CMS envelope, not a PGP message.

## Where keys live

Per-profile files under `keystore/<user>/` in the [data directory](install.md#where-your-data-lives):

| File | Contents | Protected by |
| --- | --- | --- |
| `keyring.pmk` | The wrapped Device Master Key | Argon2id over the login password |
| `portable-recovery.pmk` | The recovery password and the recovery certificate's fingerprint | AES-256-GCM under an HKDF subkey of the DMK |
| `<user>.recovery.p12` | RSA-3072 recovery key pair | PKCS#12, password = the 24-word phrase |
| `<user>.recovery.crt` | The recovery certificate | Public; pinned by fingerprint in the record above |
| `<user>.pfx` | PKCS#12 sync identity, RSA-2048 TLS key pair | A 256-bit password derived from the DMK |
| `hybrid.key` | X25519 + ML-KEM-768 private keys | AES-256-GCM under an HKDF subkey of the DMK |
| `mldsa.key` | ML-DSA-65 private seed | AES-256-GCM under an HKDF subkey of the DMK |

- The `.pfx` password is HKDF output, 256 bits of randomness. Because it is not guessable, that store is deliberately written with a minimal PBE work factor (PBES2, PBKDF2-HMAC-SHA256 + AES-256-CBC at 2,048 iterations) so it stops being the slow part of login. That iteration count is safe only because the password is random; keystores you create with a typed password in the keystore tools do not go through this writer.
- Key-bearing files are created owner-only, written via temp file + fsync + atomic rename, and the first keyring is claimed exclusively so two racing logins cannot each mint a master key.
- These files are ordinary files on purpose, so you can back them up. They are **not** in a hardware keystore. What the platform keystores protect is the app's *preference* storage:
    - **Android.** Preferences (login credential record, paired-device list, key metadata) are encrypted with an AES-256-GCM key generated in and non-exportable from the Android Keystore. Values get a fresh IV per write; preference *names* are encrypted deterministically so they can be looked up, which reveals name equality and nothing else. The app sets `FLAG_SECURE`, so Android blocks screenshots and screen recording.
    - **Desktop.** The same scheme, with the AES key held in the operating system credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service) and the encrypted values in Java Preferences.
- **Biometric unlock** seals a copy of the login password to a biometric-gated key: the Android Keystore with user authentication required, or the Secure Enclave on macOS with Touch ID. A sealed password that no longer verifies, because the password was changed elsewhere, retires the enrolment rather than being trusted.

**Back up `keystore/<user>/` together with the vault.** The Device Master Key exists in exactly one place. Lose `keyring.pmk` and the sync identity and both post-quantum keys are gone even with the correct password; the vault survives only through the recovery phrase.

## Pairing two devices

Pairing is explicit and mutual, with no trust-on-first-use: an unpaired host is refused by the sync server, and pairing only happens while you are looking at both screens. The user-facing walk-through is on the [Pairing](pairing.md) page; this is what it does underneath.

1. Opening **Manage Paired Devices** starts a pairing listener on TCP port 2324. It serves exactly one thing over plain HTTP, this device's identity bundle, and it stops when you leave the screen. No vault data is reachable there.
2. The devices exchange identity bundles: the RSA-2048 TLS public key (SPKI), the hybrid public key (X25519, 32 bytes, plus ML-KEM-768, 1,184 bytes), the ML-DSA-65 public key (1,952 bytes), and a capability bitfield. Deliberately no display name: renaming a device must never change its cryptographic identity.
3. Authenticity comes from one of two human-verifiable facts:
    - **The safety number.** `SHA-256("passman-device-safety-number-v1" ‖ bundleA ‖ bundleB)` with the bundles ordered by their own digests, shown as 25 decimal digits on both screens. Both people compare it.
    - **The pairing-code proof.** A shown code carries a fresh random nonce that never leaves the device except on that screen. The scanner keys an HMAC on the nonce over both canonical bundles and pushes it with its own bundle. A verifying proof is evidence the peer saw the screen, bound to these two identities: relaying a scanned code and swapping in another bundle invalidates it. The comparison is constant-time, a verified proof consumes the nonce so a captured push cannot be replayed, and a failed proof leaves the nonce armed so an honest peer can retry. With no nonce armed, an unsolicited push is dropped exactly as it always was.
4. On confirmation each device pins the peer's RSA SPKI, hybrid key, and ML-DSA key. Those pinned copies are what every future sync verifies against; they are never re-fetched. A pending exchange is bound to the account and session that began it, so a confirmation can never land in another account's trust store.

The pairing exchange is plaintext by design. There is no shared trust yet to authenticate a TLS channel with; the humans, or the proof, provide it.

Each pairing carries a security state: **Legacy RSA** (pre-ceremony, classical sealing until upgraded), **Awaiting confirmation** (the peer's pinned post-quantum keys went stale; sync refused both ways until the ceremony is re-run), and **Signed hybrid required** (current: only signed post-quantum payloads under the exact pinned keys). A successful transfer never promotes a pairing; only the confirmed ceremony does.

## What sync does on the wire

**Discovery: there is none.** Passman uses the `k2k` library only for its HTTP server and client and its TLS helpers. Nothing broadcasts. Peer addresses are what you paired at, plus every address a peer has since answered on, filtered before dialling to the networks this device is currently attached to.

**Transport: mutual TLS on TCP port 2323.** Each device presents its self-signed RSA-2048 certificate. The server requires a client certificate and accepts only one whose SPKI SHA-256 matches a paired device; the client pins the server to the stored fingerprint. TLS 1.3 is preferred and 1.2 permitted; there is no plaintext fallback, and with zero paired devices the server trusts nobody. The server runs only during a sync session or while receive mode is on.

**Payload sealing: a second layer inside TLS.** Every artifact is also encrypted end-to-end as an application-layer envelope:

- **Upgraded pairings:** the payload is sealed with a hybrid KEM, a fresh ephemeral X25519 agreement *and* a fresh ML-KEM-768 encapsulation, concatenated and run through HKDF-SHA256 (an AND-construction, so confidentiality holds unless both are broken) into an AES-256-GCM key. The payload carries an ML-DSA-65 signature over the envelope transcript, verified against the key pinned at pairing. Key material is never fetched over the wire for these pairings, and an unsigned envelope, or a valid signature under any other key, is rejected before anything is written.
- **Legacy pairings:** RSA-OAEP + AES-GCM, or unsigned hybrid, with peer keys fetched over the pinned TLS channel each sync. This is what pre-ceremony pairings use until upgraded.

**Per-device authorisation.** Each paired device carries an operation allowlist (passwords, PGP keys, keystores) checked per request on the receiving side, on top of the TLS pin.

**Staging and merge.** An inbound vault is staged under `database/tmp` by atomic rename, opened, verified, and merged by entry UUID with newest-wins per entry and tombstones for deletions. The result is re-sealed under this device's own keys. See [Syncing](sync.md#how-password-entries-merge) for the rules.

**What a passive observer sees.** Which addresses talk, the ports, timing, and approximate payload sizes. During pairing, the public identity bundles. During sync, TLS-encrypted traffic whose inner envelope is, for upgraded pairings, post-quantum, so recorded traffic stays confidential against a future quantum adversary. When TLS 1.2 is negotiated the certificate exchange is visible, which reveals the devices' self-signed certificates: public keys, not secrets. The transport *identity* is RSA-2048 and is not quantum-resistant; against upgraded pairings a transport-level impersonator still cannot read or forge payloads.

## Login rate limiting, and why it is in memory

The unlock screen allows 5 free attempts; from the 6th consecutive failure a cooldown starts at 30 seconds, doubles per failure, and caps at 5 minutes. A success resets it. The counter is deliberately in-memory only: killing the app clears it.

That looks like a bug until you consider the attacker. Someone who has your device does not type guesses into the unlock screen; they copy `keyring.pmk` and run Argon2id offline, where no app-side counter exists at all. The real brute-force defence is the 64 MiB, t=3 cost on the file itself. The throttle's only job is to keep the UI from being a free guessing oracle for someone briefly holding your unlocked phone.

## TOTP

TOTP secrets are ordinary entry fields. They live inside the vault JSON and are encrypted, synced, and merged exactly like passwords; there is no second store. Code generation is a self-contained RFC 6238 / RFC 4226 implementation in pure Kotlin, 6 to 8 digits, 30-second default period. `otpauth://` imports accept SHA-1, the authenticator default, and reject other algorithms rather than silently generating wrong codes.

## OpenPGP

Separate from the vault, Passman manages OpenPGP keyrings with BouncyCastle for encrypting and signing files and text. Messages use AES-256 with the integrity-protected packet; signatures use SHA-256 or SHA-512. Secret keys are protected with AES-256 under an iterated-and-salted S2K over SHA-256 at the maximum count. Keys are generated as version 4 keys so other OpenPGP software can read them. OpenPGP stays classical: there is no standard post-quantum OpenPGP in BouncyCastle yet, and Passman will not invent a private packet format and call it OpenPGP.

## What Passman does not do

- **No server, no accounts.** Nothing to sign up for; no cloud copy of anything.
- **No telemetry, analytics, or crash reporting.** No such SDKs, no such network calls.
- **No network traffic except what is described above:** the pairing listener on 2324 while the paired-devices screen is open, the sync server on 2323 during a session, and the sync client talking to a LAN address you chose. No update checks, no version pings.
- **No background sync.** Every session is user-initiated on both ends.

## Known limitations

In rough order of how much they matter. The full list with workarounds is on the [Known limits](limits.md) page.

- **The CMS vault profile** is PKCS#1 v1.5 key transport with AES-CBC, integrity from the inner signature. No decryption oracle exists, but OAEP + GCM is the right profile and is tracked.
- **Transport identity is RSA-2048.** A quantum adversary could impersonate a paired device at the TLS layer; against upgraded pairings they still could not read recorded traffic or forge a payload.
- **Legacy pairings get weaker envelope guarantees** until upgraded.
- **A compromised paired device is a standing read capability** for whatever it is allowed to sync, while your vault is unlocked. Removing it stops future syncs; it cannot revoke what it already copied.
- **Merge is whole-entry.** Concurrent edits to different fields of one entry keep one side's changes.
- **Memory hygiene is best-effort.** Key material is zeroed on every path, but the JVM copies key bytes internally, so wiping shrinks the exposure window rather than closing it.
- **Clipboard clearing is best-effort**, and OS clipboard history is outside Passman's control.
- **Screenshots are blocked on Android only.**
- **Losing `keyring.pmk` loses the sync identity and post-quantum keys**, and the vault too unless the recovery phrase was saved. That is the price of no escrow.
- **iOS is not yet supported.**

## Reporting a vulnerability

See [SECURITY.md](https://github.com/fluxxion82/passman/blob/main/SECURITY.md). Please do not open a public issue for a security report; email the address there, and allow a reasonable window for a fix before disclosure. The project is maintained by one person.
