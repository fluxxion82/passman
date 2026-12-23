# Backup & restore

## The short version

1. Back up the [data directory](install.md#where-your-data-lives) with Passman closed. Keep the vault file under `database/` and the whole `keystore/<user>/` directory. On desktop, release builds use `~/passman` or `%APPDATA%\passman` when `APPDATA` is set.
2. Open **Settings** → **Portable Vault Recovery** and confirm your master password. Save the 24-word phrase or legacy recovery password separately from the files, outside this vault.
3. Remember that a paired second device holds the entries and key files you synced to it, not this device's keys. It is a copy, not a backup: this device's sync identity, recovery files and replaced versions exist only here.

## What depends on what

```text
login password ─Argon2id─▶ keyring.pmk ─▶ Device Master Key
                                             ├─▶ <user>.pfx          sync identity
                                             ├─▶ hybrid.key, mldsa.key   post-quantum sync keys
                                             └─▶ portable-recovery.pmk ─▶ recovery secret
                                                                              └─▶ <user>.recovery.p12 ─▶ vault
```

The Device Master Key is wrapped in `keyring.pmk`. A password change can leave a second wrapping of the same key in `keyring.pmk.next` until the change finishes. There is no escrow or recovery service. What you can get back depends on what you kept.

| You have | You get |
| --- | --- |
| Data directory + login password, with the matching preferences and OS credential-store entry | Your vault, sync identity, PGP keys and keystores. Keep any passphrases for the PGP keys and keystores you use. |
| CMS vault file + matching `<user>.recovery.p12` + the recovery secret for that P12 | Your password entries with OpenSSL. Use the exported `<user>.recovery.crt` or extract the certificate from the P12. See [Decrypt outside the app](recovery.md). |
| A paired second device | Entries, PGP rings and user keystores from the last successful sync of each allowed type. The second device has its own identity and recovery files. |
| The vault file alone | An encrypted copy. Opening it requires the matching recovery private key. |
| `keystore/<user>/` alone | Your user keystores and the recovery P12 you can use with a separately backed-up vault. The password entries live in the vault file. |

## The recovery phrase

Open **Settings** → **Portable Vault Recovery**. At **Confirm it's you**, enter your **Master password** and tap **Continue**. The screen lists **P12: …**, **Certificate: …** and **Vault: …**. It also shows the recovery secret and lets you put it on the clipboard with **Copy recovery phrase** or, for a legacy profile, **Copy recovery password**.

- The recovery secret opens `<user>.recovery.p12`, a standard PKCS#12 file. Passman login uses your master password.
- It is a BIP39 English phrase carrying 256 bits of generated entropy plus a checksum. It was never derived from anything you typed.
- It is stable. Adding, editing, deleting, importing, or syncing entries does not change it, and neither does changing the login password.
- Profiles created before phrase support can still show a legacy Base64URL recovery password. **Upgrade to 24-word phrase** writes a new P12 with the same private key and certificate, so your existing CMS vault still opens with that key. Save the new phrase and back up the replacement P12. A saved copy of the old P12 still opens with its old password.

Keep the phrase in another password manager or on paper in a physically secure place. Do not keep the only copy inside this vault.

## Backing up

### Desktop

If you just received the vault in a push, open it in Passman first so the live file is in CMS format for [portable recovery](recovery.md). Quit Passman, then copy the data directory somewhere safe. For password recovery, keep the live vault file shown as **Vault: …** and the whole profile keystore directory. Include the PGP directory if you want to keep your rings.

```text
database/<hash>_encrypted_passman.database
keystore/<user>/
pgp/<user>/
```

Keep the recovery secret separately. Include the `.conflicts` siblings if you want the versions a sync displaced. Copying the whole keystore directory also keeps any staged or previous generations, such as `keyring.pmk.next`, `<user>.pfx.bak`, and `portable-recovery.previous`, if present.

The vault is sealed to the recovery key, the P12 is protected by the recovery secret, and your master password protects the keyring that unlocks the device's sync keys and sealed recovery record. Your own secret PGP rings and keystores retain their file protection and passphrases. Public certificates, public PGP rings and lock files are stored without encryption. Treat the backup as sensitive.

The **login credential and paired-device list live outside the data directory** in encrypted Java Preferences. The AES key lives in the macOS Keychain, Windows Credential Manager, or Linux Secret Service. For a restore that lets you log in as before, you need both those preferences and the matching credential-store entry alongside the file backup.

### Android

The app's files are in private storage. Passman sets `allowBackup` to `false`, and its Android data extraction rules exclude the app's data from both cloud backup and Android device transfer. **Portable Vault Recovery** shows paths and copies the secret. It offers no raw vault or recovery P12 export. Sync your entries and any other artifacts you want to keep to a paired desktop, then back up the desktop files and save the desktop's recovery secret. Use the desktop P12 and secret to recover the desktop copy.

## Restoring

### Same installation

If your matching preferences and OS credential-store entry are still available, reinstall Passman if needed and quit it before putting the data directory back where it was. Start it and log in with the same username and master password. Passman checks the saved credential before it opens the restored keyring.

### A new machine

!!! warning "Copying the data directory to a fresh machine is not a restore"
    The login credential lives in the preference store. Without it, login shows "No account". If the copied keyring, vault or identity store already exists under that name, signup refuses to use the name and shows "Account already exists".

To move to a new device:

- **Pair and sync.** Install Passman on the new device, create a profile, and pair it with a device that still works. Sync passwords, PGP keys, and keystores separately. The new device uses its own sync identity and recovery files. Its preferences, pairings, and replaced versions are local to that device.
- **Read the vault with OpenSSL.** If no working device is left, open a backed-up CMS vault with the matching recovery P12 and the secret for that P12. This gives you access to the entries outside the app. See [Decrypt outside the app](recovery.md).

## Transfer Passwords

**Settings** → **Transfer Passwords** sends passwords one way. The receiving device taps **Receive**. On the sender, tap **Send**, enter the receiver's address in **Address**, and tap **Transfer**. With no existing vault file or with a zero-byte file, Passman installs the received copy directly. Otherwise, it stages the copy and asks the receiver to choose one of these actions.

- **Merge** combines it with the local vault under the [usual rules](sync.md#how-password-entries-merge).
- **Overwrite** replaces the local vault with the received one.
- **Discard received vaults** discards the staged copy and keeps the local vault.

The address must exactly match the saved address of one, and only one, paired device on the sender; if the receiver's address has changed, update it first with the pencil in **Sync with device**. The receiver must allow password transfers from the sender. The two devices use the same mutual TLS and pinning as sync. Use **Transfer Passwords** to send a vault without starting a two-way sync session. Reopen **Transfer Passwords** to see the prompt for a copy that's still staged.

## Replaced Versions

When sync replaces a PGP ring or keystore file with a different file at the same relative path, it preserves the displaced version in `pgp/<user>.conflicts/` or `keystore/<user>.conflicts/`. **Settings** → **Replaced Versions** lists these copies.

- **Restore** appears when Passman recorded the original path in full. At **Restore this version?**, tap **Restore** to put it back. Passman preserves the version it replaces, so you can swap back. If the path was too long to record, export the copy and replace the file by hand.
- **Export** asks for your master password at **Confirm it's you**. Then **Export this version?** warns that the copy may be private key material; tap **Export** to choose where it goes, with the save dialog on desktop or the share sheet on Android.
- **Delete** opens **Delete this version permanently?**. Tap **Delete permanently** to remove that copy.
