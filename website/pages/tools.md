# PGP & keystore tools

Alongside the vault, Passman keeps your OpenPGP keys, keystores, and the tools to use them. They belong to the same profile as your password entries, with a separate sync session and per-device permission for each kind of data.

## OpenPGP keys

Passman manages OpenPGP keyrings with BouncyCastle. They live in `pgp/<user>/` in the [data directory](install.md#where-your-data-lives).

Choose **Create key** and pick an algorithm from the list.

| Choice | Notes |
| --- | --- |
| **RSA and RSA** | The default. An RSA primary key with RSA signing and encryption subkeys, 3072 or 4096 bits. |
| **Ed25519 and Curve25519 (legacy codepoints)** | Ed25519 signing and Curve25519 encryption using the older OpenPGP codepoints. |
| **ECDSA and ECDH** | Signing and encryption with NIST curves. P-384 is the default. P-521 and P-256 are also available. |
| **Ed25519 and X25519** | Ed25519 signing and X25519 encryption using RFC 9580 codepoints. |
| **Ed448 and X448** | Ed448 signing and X448 encryption using RFC 9580 codepoints. |

Passman generates version 4 key packets. The picker flags both Ed25519 choices and P-256 as key sizes NIST is retiring. Existing keys still work. If you exchange keys with other OpenPGP software, check that it supports the primary key and subkey algorithms. Sync copies keyring files even when the receiving build cannot read an algorithm. That build may fail to list the key or refuse to use it. Run the same Passman version on both devices.

**Manage a key.** With the secret key present, use **Add user ID**, **Remove user ID**, and **Revoke user ID** for identities, and **Add subkey**, **Remove**, and **Revoke** for subkeys. Open **Password** to **Change password**, or use **Delete** to delete the key. You can import public or secret rings from files. The import checks the file and rejects invalid rings and unsupported algorithms.

**Share public key** re-encodes the selected public certificate for sharing without asking for a passphrase. It reads from a public ring file and strips local trust packets from the copy. **Export private key…** asks for the key's passphrase and writes a fresh copy of only the selected secret ring, named `private-key-<key ID>.asc`. The copy keeps the protection the key has now. If a subkey has a passphrase of its own, keep that one too. On desktop, choose a place outside Passman's data directory. A USB stick formatted as FAT or exFAT cannot restrict who reads the file, so keep the stick itself safe. Passman refuses to export a ring containing an unprotected private key or subkey.

**Use a key.** Open a key under **PGP Tools** and tap **Tools**. Choose **Encrypt**, **Decrypt**, **Sign**, or **Verify** with **Text** or **File** selected. Decrypting requires the secret key, and signing requires a secret key capable of signing.

To encrypt for someone else and sign the message yourself, open the recipient's public key, choose **Encrypt**, and tick **Also sign**. Choose your own signing key under **Sign with**, enter its passphrase, and tap **Encrypt & sign**. The key you opened sets the recipient. **Sign with** sets the signer. After a successful **Encrypt & sign**, Passman remembers the signer for your account on this device only.

**Sign** produces a clear-signed message. To check it, open the signer's key and choose **Verify**, then paste the message or select the signed file. A successful check shows only the signed text as output, with the signer's primary fingerprint and signing key ID in the status. A name, if present, appears as “Name on key (not verified): `<name>`.” If you chose a different key, you'll see “This message was not signed by the selected key.” Non-blank text outside the signed block gives “This text has content outside the signed message, which the signature does not cover.”

**Decrypt** can read a signed, encrypted message with the signature unchecked. It shows “Signature present, not verified.” and adds “Claimed signer key ID: `<key ID>`.” when available. Tick **Also verify signature** and tap **Decrypt & verify** to check against the imported public keys before Passman returns the decrypted output. If the key is missing, the message shows its 16-digit uppercase hexadecimal ID in place of `<key ID>` in “No imported key matches the signature's key ID `<key ID>`. Import the sender's public key to verify, or use Decrypt to read it unverified.”

- Revoked signing key → “The key that signed this message has been revoked.”
- Signing key already expired when the message was signed → “The key that signed this message had expired when it was signed.”
- Expired signature → “This signature has expired.”

Passman 1.0.8 can read and use version 4 ML-KEM-768+X25519 encryption subkeys on version 4 keys. It prefers an eligible ML-KEM subkey for new messages to that key. Only messages encrypted to an ML-KEM subkey have post-quantum protection. To use one in 1.0.8, import a key that already has it.

OpenPGP encryption uses AES-256 with an integrity-protected packet. **Sign** and **Encrypt & sign** use SHA-512 for the message signature. Passman protects the secret keys it generates with AES-256 and salted, iterated SHA-256 S2K at the maximum encoded count. Imported secret rings retain their original protection.

## Keystores

Passman creates and manages PKCS#12 keystores, the `.p12` / `.pfx` files Java and many other tools use. Your keystores live in `keystore/<user>/`. The app keeps its identity and recovery files there too, outside the keystore list and sync bundles.

Open **Keystore** and tap **Create keystore**. Give the store a password and choose an RSA key pair or an AES secret key as its first entry. Open the store with its password to see its aliases. Use **Add** and then **Add key** to add RSA or AES entries. Select an alias and open **Tools** to encrypt or decrypt text and files with either kind of key, or to sign and verify with an RSA key. **Delete** removes the alias when one is selected. With no alias selected, **Share keystore file** shares the store and **Delete** deletes it.

Keystores you create with a typed password are written by the standard PKCS#12 keystore implementation, not by Passman's reduced-cost writer. The app's own sync identity store uses PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC at 2,048 iterations, with a password derived from the Device Master Key. Legacy recovery P12 files also used this writer with generated recovery secrets.

## Syncing keys and keystores

Both are synced as files. You can change **PGP** and **Keystore** under **Allowed sync** on the peer's card in **Settings** → **Manage Paired Devices**. The receiving device enforces its permissions when the peer requests the artifact. Sync compares paths relative to the artifact directory and skips identical files. When the received file differs, it replaces the local version and the displaced version moves into the sibling `.conflicts` directory. Deletions do not propagate. Incoming bundles are limited to 1,024 entries and 50 MiB of uncompressed data. The details are on the [Syncing](sync.md#how-pgp-keys-and-keystores-merge) page.

In **Settings** → **Replaced Versions**, use **Restore** when the app recorded the full original path. Passman preserves the version that the restore replaces. If the original path could not be recorded in full, use **Export** and replace the file yourself. **Export** asks for your master password in **Confirm it's you**. To discard a preserved copy, tap **Delete** and confirm with **Delete permanently**.

Give the files you create names you would not pick twice. Two devices that each create `work.pfx` are creating different files under one name.
