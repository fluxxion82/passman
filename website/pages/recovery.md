# Decrypt outside the app

## What you need

For a vault saved or converted by Passman 1.0.8, all you need is the **24-word recovery phrase** and the **vault file**. If the profile still uses a generated Base64URL recovery password, use that where these steps ask for the phrase.

Open **Settings** → **Portable Vault Recovery**, confirm your master password, and save the phrase outside Passman. **Vault: …** shows the path to the live file, `database/<hash>_encrypted_passman.database` in the [data directory](install.md#where-your-data-lives). On Android the vault is in app-private storage and Passman cannot export it. You can sync to a paired desktop and back up that desktop's vault and recovery phrase.

If you just received a vault, open your password list in Passman first so it can convert the file. Check that the recovery screen says the phrase and vault file are enough. A conversion can be deferred on a volume that does not support file locks. Use the live file shown in Settings, since an older copy can have a different format.

If you choose **Upgrade to 24-word phrase**, save the phrase before tapping **I have saved this phrase**, then check that the upgrade completed. The recovery screen shows the previous recovery password separately for backups made before the upgrade. If the screen says the vault still opens only with your previous recovery password, tap **Finish upgrade** before relying on the new phrase for the live file.

## OpenSSL version

You need **OpenSSL 3.0 or newer**. Run `openssl version` first. The `openssl` shipped with macOS is LibreSSL, which cannot read or write this format. OpenSSL 1.1.1 cannot either. If OpenSSL 3 is installed through Homebrew on Apple silicon, you can put it first on your path with `export PATH="/opt/homebrew/opt/openssl@3/bin:$PATH"`.

## Read the vault

Save the following as `recover-vault.sh`. It works in Bash and Zsh. Run `bash recover-vault.sh read "/absolute/path/to/vault"` (or use `zsh`) and enter the phrase exactly as shown when prompted. The script reads it without echoing it and prints the decrypted JSON. The JSON contains your passwords in plaintext, so run it in a private terminal on a machine you trust.

Other processes on this machine can see the intermediate HMAC key and the derived vault key while the OpenSSL commands that take them as arguments run.

```bash
set +x
set +a
set -eu
set -o pipefail
umask 077

usage() {
  printf 'Usage: %s read|edit /absolute/path/to/vault\n' "$0" >&2
  exit 2
}

[ "$#" -eq 2 ] || usage
case "$1" in read|edit) ;; *) usage ;; esac
case "$2" in /*) ;; *) usage ;; esac
mode=$1
vault=$2
if [ ! -f "$vault" ]; then
  printf 'Vault file not found.\n' >&2
  exit 1
fi

if [ "$mode" = edit ]; then
  work_dir=$(mktemp -d "${vault}.recovery.XXXXXX")
else
  work_dir=$(mktemp -d "${TMPDIR:-/tmp}/passman-vault.XXXXXX")
fi
trap 'rm -rf "$work_dir"' EXIT
trap 'exit 1' HUP INT TERM

unset passman_recovery_secret prk kek
printf 'Recovery phrase or password: ' >&2
IFS= read -r -s passman_recovery_secret
printf '\n' >&2
[ -n "$passman_recovery_secret" ] || exit 1

# HKDF-Extract with the vault salt, then one HKDF-Expand block.
prk=$(printf '%s' "$passman_recovery_secret" |
  openssl mac -digest SHA256 -macopt key:passman-vault-v1 HMAC)
unset passman_recovery_secret
kek=$(printf 'aes-256-wrap\001' |
  openssl mac -digest SHA256 -macopt "hexkey:$prk" HMAC)
unset prk
key_id=706173736d616e2d7661756c742d7631

open_vault() {
  openssl cms -decrypt -binary -inform DER -secretkey "$kek" \
    -in "$1" -out "$2"
}

seal_vault() {
  openssl cms -encrypt -binary -aes-256-gcm -outform DER \
    -secretkey "$kek" -secretkeyid "$key_id" -in "$1" -out "$2"
}

json="$work_dir/passwords.json"
open_vault "$vault" "$json" || exit
if [ "$mode" = read ]; then
  cat "$json"
  exit
fi

if [ ! -s "$json" ]; then
  printf '[]\n' > "$json"
fi
"${EDITOR:-vi}" "$json"

new_vault="$work_dir/vault.der"
seal_vault "$json" "$new_vault" || exit
open_vault "$new_vault" "$work_dir/verified.json" || exit
cmp "$json" "$work_dir/verified.json"
mv -f "$new_vault" "$vault"
```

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

## Edit and put back the vault

Quit Passman and make a backup of the vault file. Run `bash recover-vault.sh edit "/absolute/path/to/vault"` (or use `zsh`). The script opens the JSON in the editor named by `EDITOR`, or `vi` by default. Set `EDITOR` to an executable name or path. Use an editor that waits until you finish and keeps any swap and backup files out of shared locations. Use encrypted storage for the vault and temporary files.

Save a valid JSON array. Preserve each entry's `uuid`, `activity`, and `createdAt`, including deletion records. To make a changed entry win a later sync merge against older live copies, set its `dateCreated` to the current time in epoch milliseconds.

After the editor closes, OpenSSL writes a DER CMS `AuthEnvelopedData` file with one AES-256 key-wrap recipient named `passman-vault-v1` and AES-256-GCM content with a 12-byte nonce and 16-byte tag. The script reopens the new vault, compares the plaintext with the edited file, and replaces the original only if every command succeeded. Passman still requires the JSON to follow the entry schema. The script removes its temporary directory when it exits. Start Passman and open the password list on the installation that already opens this profile.

## Vault files and backups made before 1.0.8

Older portable vaults use RSA and still need the matching `<user>.recovery.p12`, the password or phrase that opens that P12, and the vault file. Have the matching `<user>.recovery.crt` on hand or extract it from the P12 as shown below. A phrase upgrade in 1.0.8 leaves the old P12 in place. Use the previous recovery password for it if Settings shows one. A `.premigration.v2` copy can contain an earlier app-specific format. These commands apply to the older RSA CMS format.

The vault holds CMS `EnvelopedData` with RSA key transport and AES-256-CBC content. The content is an attached CMS `SignedData` object signed with the same RSA key.

### Read an older RSA vault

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

### Edit and put back an older RSA vault

Follow the JSON and editing guidance above. After editing `$TMP_DIR/passwords.json`, use the following commands in the same Bash session to sign and encrypt it, reopen it, verify the signature, and compare the result before replacing the original.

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

Exit the Bash session when you are done so the trap removes the temporary PEM private key and plaintext JSON. Let `openssl pkcs12` and `keytool` prompt for the recovery secret. Keep it out of command lines, shell history and environment variables. Use encrypted storage because deleting the temporary files may leave copies on disk.
