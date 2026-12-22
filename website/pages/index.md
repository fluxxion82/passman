# Passman

A local-only password manager for Android and desktop. There is no cloud, no account server, and no telemetry. Your vault lives on the devices you own, and two of them sync directly over your local network.

[Download 1.0.5](install.md){ .md-button .md-button--primary }
[Source on GitHub](https://github.com/fluxxion82/passman){ .md-button }

!!! warning "Alpha software, no audit"
    Passman is new and has not received an independent security audit. The design is written up on this site, in the [Security model](security.md) and the pages it links to, in enough detail to judge it yourself. Until you have, do not trust it with data you cannot afford to lose.

## Why I made it

I was never completely happy with the password managers I tried. They either would not let me export a backup without paying, or they synced through someone else's servers, which meant giving up more control over my own data than I was comfortable with. I wanted a vault that stays on my devices, backups I make myself, and a place to keep the practical cryptography tools that tend to get scattered around: PGP keys, keystores, and the tools to work with them.

Passman is that. You create a local profile on each device, with no hosted Passman account, advertising, analytics, or developer-operated sync service. You choose when the devices exchange data and which artifacts they can receive. The files you need for a backup are in your own data directory.

The longer story of how Passman came about is in [my write-up](https://sterlingalbury.com/#projects/passman).

## What it does

- **Password vault.** Store usernames, passwords, websites, notes, TOTP seeds for generating codes, and custom fields. Passman encrypts the vault on disk and opens it when you log in with your password or enrolled biometrics.
- **Direct device sync.** Pair two devices you own by scanning a QR code, pasting a pairing code, or comparing a 25-digit safety number, then sync directly between them behind mutual TLS, with signed post-quantum hybrid encryption on the payload for current pairings. Nothing is uploaded anywhere, because there is nowhere to upload it to. See [Pairing](pairing.md).
- **Backups you own.** The vault and its recovery key are ordinary files. To decrypt the vault with OpenSSL, keep the vault file, its matching recovery P12, and the secret that opens that P12. New profiles use a 24-word recovery phrase.
- **OpenPGP and keystore tools.** Create and manage PGP keys, encrypt, sign and verify text or files, and keep PKCS#12 keystores in the same place.

## How it fits together

```text
login password ─Argon2id─▶ device keyring ─▶ sealed recovery record
                                                    └─▶ recovery secret ─▶ recovery P12 ─▶ vault (CMS)
```

Your login password unlocks the keyring for your profile on this device. Passman uses Argon2id to derive the key that unwraps the keyring and separately to check the login password for current credentials. The keyring protects the sync identity keys and the local record of your recovery secret. PGP secret keys and keystores you create keep the passphrases or passwords you give them.

Passman saves your vault as a standard CMS envelope addressed to your profile's recovery certificate. The matching private key is in the recovery P12, so a copy of the vault file on its own cannot be opened without that P12 and the secret that unlocks it. To find the files and recovery secret, open **Settings** → **Portable Vault Recovery**, enter your **Master password** in **Confirm it's you**, and tap **Continue**. The dialog shows the P12, certificate, and vault paths. Use **Copy recovery phrase** or, on a legacy profile, **Copy recovery password**.

Sync is a manual, mutual session. Start it on both devices within the countdown. You normally have 60 seconds, or 10 seconds when Passman can tell that none of the saved addresses is on your local network. Each session pushes and pulls one artifact. Passwords merge by entry UUID, and OpenPGP rings and keystores merge by file path. Each device keeps its own identity and recovery files. On current pairings, the payload over mutual TLS is encrypted with X25519 + ML-KEM-768 and signed with ML-DSA-65.

## Where to go next

| Page | Read it when |
| --- | --- |
| [Install](install.md) | You want the app, and to know where it keeps your data. |
| [Pairing](pairing.md) | You have two devices and want them to trust each other. |
| [Syncing](sync.md) | You want to know exactly what a sync moves and how conflicts resolve. |
| [Backup & restore](backup.md) | You want to survive a lost or broken device. |
| [Decrypt outside the app](recovery.md) | You have your vault file, recovery P12, and its secret, and want to open the vault with OpenSSL. |
| [Security model](security.md) | You want to judge the cryptography before trusting it. |
| [Known limits](limits.md) | You want the honest list of what it does not do. |
