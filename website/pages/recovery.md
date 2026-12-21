# Decrypt outside the app

Passman stores each profile's password list as JSON inside a standard CMS envelope. With the vault file, its matching recovery P12, and that P12's recovery secret, you can decrypt, read, edit, and re-encrypt a CMS vault with stock OpenSSL. You can recover the entries even if you no longer have a working Passman installation.

## What you need

- `<user>.recovery.p12`, which holds the recovery private key and its certificate.
- `<user>.recovery.crt`, the matching recovery certificate. The vault is encrypted to this certificate and signed with its key. The examples use the exported certificate. If you only saved the matching P12, you can extract the certificate from it.
- The vault file, `<hash>_encrypted_passman.database` under `database/`.
- The secret for the copy of the P12 you're opening. For current profiles this is the 24-word recovery phrase. Older profiles can still have a generated Base64URL recovery password.
- OpenSSL. A current JDK's `keytool` is optional for inspecting the P12.

Open **Settings** → **Portable Vault Recovery**. At **Confirm it's you**, enter your **Master password** and tap **Continue**. You'll see **P12: …**, **Certificate: …** and **Vault: …**, along with the phrase and **Copy recovery phrase**. A legacy profile shows its password and **Copy recovery password**. On desktop the files are under `keystore/<user>/` and `database/` in the [data directory](install.md#where-your-data-lives). This procedure is for desktop. Android keeps the files in app-private storage. On Android this screen shows the paths and the recovery secret, but Passman cannot export the files.

If you use **Upgrade to 24-word phrase**, Passman keeps the private key and certificate and writes a replacement P12. Back up that P12 and save the new phrase. A previously saved copy of the old P12 still opens with the old password.

A live vault last written by an inbound sync push can still be in an interim format. If you haven't opened the vault since the push, log in once and open the vault in Passman so it converts the file to CMS before you use these commands. Use the live **Vault: …** path, since a `.premigration.v2` copy can contain an earlier format. Quit Passman and back up the vault, P12, and certificate before making any changes. Keep the recovery secret separately.

## The format

```text
CMS EnvelopedData                       AES-256-CBC content, key transported with RSA to the recovery certificate
  └─ CMS SignedData                     SHA-256 with RSA, signed by the same certificate, attached content
       └─ JSON array of password entries (an untouched new vault can have empty content)
```

The recovery key is RSA-3072 and its certificate is self-signed. After login, Passman uses the device's keyring to unseal the recovery secret, which opens the P12. For a CMS vault, the private key opens the envelope and the recovery certificate verifies the signature. The full chain is on the [Security model](security.md#the-vault-at-rest) page.

## Read the JSON

The examples use Bash and a profile called `work`. Set `PROFILE_DIR` to the absolute path of the directory containing the recovery files and `VAULT_PATH` to the absolute path of the live vault file. Replace `work` in the filenames with your profile name. The paths shown in **Portable Vault Recovery** give you these values.

`keytool` can inspect the P12. At its password prompt, type or paste the 24 words separated by single spaces, or enter the legacy recovery password for that P12.

```bash
keytool -list -v -storetype PKCS12 -keystore "$PROFILE_DIR/work.recovery.p12"
```

Use the matching certificate from your backup. If you need to extract it from the P12, run `openssl pkcs12 -in "$PROFILE_DIR/work.recovery.p12" -clcerts -nokeys -out "$PROFILE_DIR/work.recovery.crt"`.

Run the next two blocks in the same Bash session, leaving it open while you edit. Both blocks start with `set -e`, so if any command fails the session exits, the `trap` removes the temporary files, and the live vault is left untouched; open a new session and start again from the first block. The first block extracts the private key into a temporary, owner-only directory, decrypts the envelope, verifies the signature, and writes the JSON to a file.

```bash
set -e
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
  -certfile "$PROFILE_DIR/work.recovery.crt" -nointern \
  -in "$TMP_DIR/vault.signed.p7m" \
  -out "$TMP_DIR/passwords.json"
```

`openssl pkcs12` prompts for the recovery secret. The `-certfile` and `-nointern` options require OpenSSL to check the signature against your known recovery certificate instead of trusting a certificate supplied by the message. `-noverify` skips certificate chain validation for your self-signed certificate while still checking the message signature. Passman checks the certificate from the P12 against the fingerprint in its sealed recovery record before verifying the signature. See the [OpenSSL CMS verification options](https://docs.openssl.org/3.0/man1/openssl-cms/#verification-options).

## What the JSON contains

A saved vault contains a JSON array of entries. A freshly created vault that's never been saved can decrypt to an empty file. Passman reads that as an empty vault. Use `[]` if you want to start editing it as JSON.

| Field | Meaning |
| --- | --- |
| `uuid` | The entry's stable identity. Sync matches on this. Never change it. |
| `id` | A string display ordinal that Passman renumbers. Deleted rows carry `"0"`. The deletion record in `activity` is what marks a row as deleted. |
| `entryName`, `username`, `password`, `website`, `notes` | The entry itself |
| `totpSeed` | A raw Base32 seed or an `otpauth://totp/` URI. An empty string means there is no seed. |
| `customFields` | An array of objects with `label`, `value`, and optional `secret`, which defaults to `false`. |
| `dateCreated` | The last-modified time in epoch milliseconds. Of two live copies, the newer one supplies the credential fields, and a tie keeps the local fields. |
| `createdAt` | The first creation time in epoch milliseconds. A merge keeps the earliest known value. |
| `activity` | The entry history. Each record has `at` in epoch milliseconds, `kind` (`"created"`, `"edited"`, or `"deleted"`), and optional `device`. A `"deleted"` record makes the entry a tombstone. |

Passman hides tombstones and prunes them when their latest deletion record is more than 90 days old on an applicable read or merge. You may see them in a backup taken before that pruning. During a merge, a tombstone takes precedence over an edit regardless of the clocks. Passman combines the histories and keeps up to 20 records, giving deletion records priority.

## Edit and re-encrypt

Preserve each entry's `uuid`, `activity`, and `createdAt`, including the deletion records on tombstones. Sync uses the UUID to match the entry and can only bring back history a peer still has. If you want your edits to win a later sync merge against older live copies, set `dateCreated` to the current time in epoch milliseconds for each entry you changed. Check that your edited `$TMP_DIR/passwords.json` is a valid JSON array with fields of the types above. The commands sign it, encrypt it into a temporary file beside the live vault, then decrypt and verify that file and compare the result with your edited JSON before replacing the live vault.

```bash
set -e
openssl cms -sign -binary -nodetach -md sha256 \
  -in "$TMP_DIR/passwords.json" \
  -signer "$PROFILE_DIR/work.recovery.crt" \
  -inkey "$TMP_DIR/recovery.key.pem" \
  -outform DER -out "$TMP_DIR/vault.signed.new.p7m"

NEW_VAULT=$(mktemp "${VAULT_PATH}.new.XXXXXX")
trap 'rm -rf "$TMP_DIR"; rm -f "$NEW_VAULT"' EXIT

openssl cms -encrypt -binary -aes256 \
  -in "$TMP_DIR/vault.signed.new.p7m" \
  -outform DER -out "$NEW_VAULT" \
  "$PROFILE_DIR/work.recovery.crt"

openssl cms -decrypt -binary -inform DER \
  -in "$NEW_VAULT" \
  -recip "$PROFILE_DIR/work.recovery.crt" \
  -inkey "$TMP_DIR/recovery.key.pem" \
  -out "$TMP_DIR/verified.signed.p7m"

openssl cms -verify -binary -inform DER -noverify \
  -certfile "$PROFILE_DIR/work.recovery.crt" -nointern \
  -in "$TMP_DIR/verified.signed.p7m" \
  -out "$TMP_DIR/verified.passwords.json"

cmp "$TMP_DIR/passwords.json" "$TMP_DIR/verified.passwords.json"
mv "$NEW_VAULT" "$VAULT_PATH"
```

Start Passman and log in on the installation that already opens this profile. If the entries follow the vault schema and you used the matching recovery key and certificate, Passman opens the edited vault through the usual login. The recovery files give you access to the vault contents outside the app. See [Restoring](backup.md#restoring) for what the app needs to log in.

## Handle the secrets carefully

- Keep the recovery secret out of command lines, shell history, and environment variables. Let `openssl pkcs12` and `keytool` prompt for it.
- These CMS commands take a private key in PEM form, so the procedure extracts that key from the P12 to a temporary file. Exit the Bash session when you're done so the `trap` can remove the temporary files. Cleanup depends on the shell reaching the trap, and deletion can leave copies on storage. Use an encrypted disk for the temporary files and the vault.
- `passwords.json` is your whole vault in plaintext. Do not leave it around, and do not open it in an editor that keeps backups or swap files in a shared location.
