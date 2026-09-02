# Decrypt outside the app

Passman stores each profile's password list as JSON inside a standard CMS envelope. You can decrypt it, read it, edit it, and re-encrypt it with stock OpenSSL. Passman is not needed for any of that, which is the point: if the app is gone, your passwords are not.

## What you need

- `<user>.recovery.p12`: the recovery private key. Its password is the 24-word recovery phrase.
- `<user>.recovery.crt`: the recovery certificate, which is both the vault's recipient and its signer.
- The vault file, `<hash>_encrypted_passman.database`.
- The 24-word phrase.
- OpenSSL. `keytool` from any JDK is optional, for inspecting the P12.

Settings → **Portable Vault Recovery** shows the exact paths and the phrase. On desktop the files are under `keystore/<user>/` and `database/` in the [data directory](install.md#where-your-data-lives). On Android they are in app-private storage and cannot be copied out without a rooted device; this page is a desktop procedure.

Back up all three files together before touching anything. Quit Passman before replacing the vault file.

## The format

```text
CMS EnvelopedData                       AES-256-CBC content, key transported with RSA to the recovery certificate
  └─ CMS SignedData                     SHA-256 with RSA, signed by the same certificate, attached content
       └─ JSON array of password entries
```

The recovery key is RSA-3072 and self-signed. Passman itself opens the vault this way on every read: after login, the keyring unseals the recovery password, the password opens the P12, and the private key opens the envelope. The full chain is on the [Security model](security.md#the-vault-at-rest) page.

## Read the JSON

`keytool` can inspect the P12. It prompts for the phrase: type or paste the 24 words separated by single spaces.

```bash
keytool -list -v -storetype PKCS12 -keystore "$PROFILE_DIR/work.recovery.p12"
```

The examples use a profile called `work`. Replace it, `$PROFILE_DIR`, and `$VAULT_PATH` with the values Settings showed you.

Extract the private key into a temporary, owner-only directory, decrypt the envelope, verify the signature, and print the JSON:

```bash
umask 077
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

openssl pkcs12 -in "$PROFILE_DIR/work.recovery.p12" -nocerts -nodes \
  -out "$TMP_DIR/recovery.key.pem"

openssl cms -decrypt -binary -inform DER \
  -in "$VAULT_PATH" \
  -recip "$PROFILE_DIR/work.recovery.crt" \
  -inkey "$TMP_DIR/recovery.key.pem" \
  -out "$TMP_DIR/vault.signed.p7m"

openssl cms -verify -binary -inform DER -noverify \
  -in "$TMP_DIR/vault.signed.p7m" \
  -out "$TMP_DIR/passwords.json"
```

`openssl pkcs12` prompts for the phrase. `-noverify` skips certificate chain validation, which cannot succeed for a self-signed certificate; it does not skip signature verification. Passman additionally requires that the signer matches the certificate pinned in its keyring.

## What the JSON contains

An array of entries. The fields that matter:

| Field | Meaning |
| --- | --- |
| `uuid` | The entry's stable identity. Sync matches on this. Never change it. |
| `id` | Display order only. Passman renumbers it; `"0"` marks a deleted entry. |
| `entryName`, `username`, `password`, `website`, `notes` | The entry itself |
| `totpSeed` | The TOTP secret, if any |
| `customFields` | Extra name/value pairs |
| `dateCreated` | Despite the name, the last-modified time. It is the last-writer-wins key for sync. |
| `createdAt` | When the entry was first created |
| `activity` | The entry's history. A record whose kind is a deletion makes the entry a tombstone. |

Deleted entries stay in the file for 90 days as tombstones, so you may see rows with `id` `"0"` and a deletion record in `activity`. They are not shown in the app.

## Edit and re-encrypt

Preserve every entry's `uuid`. Dropping an entry's `activity` or `createdAt` resets its history on this device; a later sync unions the history back in from peers. After editing `$TMP_DIR/passwords.json`, sign it, encrypt the signed object, then decrypt and verify the new file before replacing the live vault:

```bash
openssl cms -sign -binary -nodetach -md sha256 \
  -in "$TMP_DIR/passwords.json" \
  -signer "$PROFILE_DIR/work.recovery.crt" \
  -inkey "$TMP_DIR/recovery.key.pem" \
  -outform DER -out "$TMP_DIR/vault.signed.new.p7m"

openssl cms -encrypt -binary -aes256 \
  -in "$TMP_DIR/vault.signed.new.p7m" \
  -outform DER -out "$TMP_DIR/work.vault.new.p7m" \
  "$PROFILE_DIR/work.recovery.crt"

openssl cms -decrypt -binary -inform DER \
  -in "$TMP_DIR/work.vault.new.p7m" \
  -recip "$PROFILE_DIR/work.recovery.crt" \
  -inkey "$TMP_DIR/recovery.key.pem" \
  -out "$TMP_DIR/verified.signed.p7m"

openssl cms -verify -binary -inform DER -noverify \
  -in "$TMP_DIR/verified.signed.p7m" \
  -out "$TMP_DIR/verified.passwords.json"

cmp "$TMP_DIR/passwords.json" "$TMP_DIR/verified.passwords.json"
mv "$TMP_DIR/work.vault.new.p7m" "$VAULT_PATH"
```

Start Passman and log in. The edited vault opens like any other.

## Handle the secrets carefully

- Never put the phrase on a command line, in shell history, or in an environment variable. Let `openssl pkcs12` and `keytool` prompt for it.
- The temporary private-key file exists because OpenSSL's CMS commands do not read a P12 directly. The `trap` removes the directory on exit, but secure deletion is not guaranteed on modern storage. Do this on an encrypted disk.
- `passwords.json` is your whole vault in plaintext. Do not leave it around, and do not open it in an editor that keeps backups or swap files in a shared location.
