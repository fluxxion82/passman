# Passman

A local-only password manager for Android and desktop. There is no cloud, no account server, and no telemetry. Your vault lives on the devices you own, and two of them sync directly over your local network.

[Download 1.0.5](install.md){ .md-button .md-button--primary }
[Source on GitHub](https://github.com/fluxxion82/passman){ .md-button }

!!! warning "Alpha software, no audit"
    Passman is new and has not received an independent security audit. The design is written up on this site in enough detail to judge it yourself. Until you have, do not trust it with data you cannot afford to lose.

## Why I made it

I was never completely happy with the password managers I tried. They either would not let me export a backup without paying, or they synced through someone else's servers, which meant giving up more control over my own data than I was comfortable with. I wanted a vault that stays on my devices, backups I make myself, and a place to keep the practical cryptography tools that tend to get scattered around: PGP keys, keystores, and the tools to work with them.

Passman is that. There is no Passman account, no advertising, no analytics, and no developer-operated sync service in the middle. The goal is not to hide every detail behind a polished cloud product. It is to give you useful tools and leave the choices in your hands.

## What it does

- **Password vault.** Entries with username, password, website, notes, TOTP codes, and custom fields, encrypted at rest under keys that only your login password unlocks.
- **Direct device sync.** Pair two devices you own by scanning a code, then sync over your LAN behind mutual TLS with post-quantum sealing on the payload. Nothing is uploaded anywhere, because there is nowhere to upload it to.
- **Backups you own.** The vault and its keys are ordinary files. A 24-word recovery phrase lets you decrypt the vault with stock OpenSSL if the app is gone.
- **OpenPGP and keystore tools.** Create and manage PGP keys, encrypt, sign and verify text or files, and keep PKCS#12 keystores in the same place.

## How it fits together

```text
login password ─Argon2id─▶ device keyring ─▶ recovery record
                                                  └─▶ recovery P12 (24-word phrase) ─▶ vault (CMS)
```

Your login password is the only secret you memorise, and the only place a memory-hard key derivation runs. It unwraps a small per-device keyring. Every other key on the device is sealed under that keyring, and the vault itself is a standard CMS envelope addressed to a per-profile recovery certificate. That is why a copy of the vault file plus the 24-word recovery phrase is enough to read it without Passman, and why a copy of the vault file alone is worth nothing to an attacker.

Sync is a manual, mutual session. You tap sync on both devices within a minute of each other, each pushes its copy and pulls the other's, and the two are merged entry by entry. The wire is mutual TLS on your LAN, and the payload is additionally sealed with X25519 + ML-KEM-768 and signed with ML-DSA-65 on current pairings.

## Where to go next

| Page | Read it when |
| --- | --- |
| [Install](install.md) | You want the app, and to know where it keeps your data. |
| [Pairing](pairing.md) | You have two devices and want them to trust each other. |
| [Syncing](sync.md) | You want to know exactly what a sync moves and how conflicts resolve. |
| [Backup & restore](backup.md) | You want to survive a lost or broken device. |
| [Decrypt outside the app](recovery.md) | You want your passwords back with nothing but OpenSSL. |
| [Security model](security.md) | You want to judge the cryptography before trusting it. |
| [Known limits](limits.md) | You want the honest list of what it does not do. |
