# Backup & restore

## The short version

1. Back up the whole [data directory](install.md#where-your-data-lives) with Passman closed. On desktop that is `~/passman` or `%APPDATA%\passman`.
2. Write down the 24-word recovery phrase from Settings → **Portable Vault Recovery**, somewhere that is not this vault.
3. Remember that a paired second device holds your *entries*, not this device's keys. It is a copy, not a backup.

## What depends on what

```text
login password ─Argon2id─▶ keyring.pmk ─▶ Device Master Key
                                             ├─▶ <user>.pfx          sync identity
                                             ├─▶ hybrid.key, mldsa.key   post-quantum sync keys
                                             └─▶ portable-recovery.pmk ─▶ 24-word phrase
                                                                              └─▶ <user>.recovery.p12 ─▶ vault
```

The Device Master Key exists in exactly one place, wrapped inside `keyring.pmk`. There is no escrow and no recovery service. What you can get back depends on what you kept:

| You have | You get |
| --- | --- |
| Data directory + login password, restored into the same installation | Everything: vault, sync identity, PGP keys, keystores |
| Vault file + `<user>.recovery.p12` + `<user>.recovery.crt` + the 24-word phrase | Your password entries as JSON, with OpenSSL. See [Decrypt outside the app](recovery.md). No sync identity, no PGP keys. |
| A paired second device | Your entries and synced keyrings as of the last sync. Not this device's identity or recovery files. |
| The vault file alone | Nothing. It is sealed to the recovery key, which is sealed to the keyring. |
| `keystore/<user>/` alone | Nothing useful. |

## The recovery phrase

Settings → **Portable Vault Recovery** shows the paths of the recovery files and the 24-word phrase. **Copy recovery phrase** puts it on the clipboard.

- It is the password of `<user>.recovery.p12`, a standard PKCS#12 file. It is not your login password and cannot be used to log in.
- It is a BIP39 English phrase carrying 256 bits of generated entropy plus a checksum. It was never derived from anything you typed.
- It is stable. Adding, editing, deleting, importing, or syncing entries does not change it, and neither does changing the login password.
- Profiles created before phrase support show a legacy Base64URL recovery password instead. **Upgrade to 24-word phrase** replaces it. The recovery key and certificate are kept, so the vault is not re-encrypted, but the old password stops working: record the new phrase before relying on it.

Keep the phrase in another password manager or on paper in a physically secure place. Do not keep the only copy inside this vault.

## Backing up

### Desktop

Quit Passman, then copy the data directory somewhere safe. The minimum that matters is:

```text
database/
keystore/<user>/
pgp/<user>/
```

plus the `.conflicts` siblings if you want the versions a sync displaced. Everything in there is encrypted: the vault under the recovery key, the key files under the keyring, the keyring under your password, and your own PGP rings and keystores under the passphrases you gave them. The backup can sit on ordinary storage, but it is your account; treat it as sensitive.

The **login credential and paired-device list are not in the data directory.** They live in the OS-protected preference store: an AES key in the macOS Keychain, Windows Credential Manager, or Linux Secret Service, over Java Preferences. A whole-user backup (Time Machine, a disk image) brings them along. A copy of the data directory alone does not.

### Android

The app's files are in private storage. Android's own backup and device-to-device transfer skip Passman, and there is no export button for the raw files. On Android your backup is a paired desktop: keep syncing to it, and back up the desktop. The Android device's own recovery phrase exists, but the files it would open never leave the phone.

## Restoring

### Same installation

Reinstall Passman if needed, quit it, put the data directory back where it was, start it, and log in with the same username and login password. The preference store is still there, so the credential check passes and the keyring opens.

### A new machine

!!! warning "Copying the data directory to a fresh machine is not a restore"
    The login credential lives in the preference store, not in the data directory. On a fresh machine Passman finds an account it cannot log into, and refuses to create a new one under that name because the keyring already exists. Do not expect this path to work today.

To move to a new device:

- **Pair and sync.** Install Passman on the new device, create a profile with the same username, pair it with a device that still works, and sync passwords, PGP keys, and keystores. This carries everything except the old device's identity and recovery files, which the new device generates for itself.
- **Read the vault with OpenSSL.** If no working device is left, the vault file, the two recovery files, and the 24-word phrase give you the entries as JSON. See [Decrypt outside the app](recovery.md).

## Transfer Passwords

Settings → **Transfer Passwords** is a one-way push, separate from sync. The receiving device taps **Receive**; the sending device enters its address and taps **Transfer**. The receiver gets a staged copy and a choice:

- **Merge** it into the local vault under the [usual rules](sync.md#how-password-entries-merge)
- **Overwrite** the local vault with the received one
- **Delete** the received copy

The address must resolve to a paired device; the same mutual TLS and pinning apply as for sync, and an unpaired host is refused. Use it to seed a new device, or to push a known-good vault over one you no longer trust, without waiting for a mutual session.

## Replaced Versions

Sync never deletes a PGP keyring or keystore it displaces. The old file is renamed into `pgp/<user>.conflicts/` or `keystore/<user>.conflicts/`, and Settings → **Replaced Versions** lists what is there. Each entry can be restored to its original place, exported to a file of your choosing after re-entering the login password, or deleted for good.
