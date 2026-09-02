# PGP & keystore tools

Alongside the vault, Passman keeps the other security material that tends to get scattered around, and the tools to use it. These features share the same profile, the same sync, and the same per-device permissions, but they are separate from the vault: a PGP key is never involved in encrypting your passwords.

## OpenPGP keys

Passman manages OpenPGP keyrings with BouncyCastle. They live in `pgp/<user>/` in the [data directory](install.md#where-your-data-lives).

**Create a key** with one of:

| Choice | Notes |
| --- | --- |
| RSA | Interoperates with everything |
| DSA / ElGamal | Legacy; for compatibility with old correspondents |
| Ed25519 + Curve25519 | Small, fast, widely supported; the best default alongside RSA |
| NIST ECDSA + ECDH | For environments that require NIST curves |
| Ed25519 + X25519, Ed448 + X448 | The RFC 9580 codepoints; newer than many implementations support |

Keys are generated as version 4 keys so older OpenPGP software can read them. If you sync keys between devices, create them with an algorithm both builds know; a build that predates an algorithm refuses a key that uses it rather than importing something broken.

**Manage a key:** add and remove user IDs, add and modify subkeys, change the passphrase, and delete the key. **Import** public or secret keys from files; imports are validated before they land, so a junk or unsupported ring is refused rather than silently stored. **Export** a public key freely; exporting a secret key asks for its passphrase first.

**Use a key** on text or a file: encrypt, decrypt, sign, verify, encrypt and sign, decrypt and verify. Messages use AES-256 with the integrity-protected packet; signatures use SHA-256 or SHA-512. Secret keys are protected with AES-256 under an iterated-and-salted S2K at the maximum count.

## Keystores

Passman creates and manages PKCS#12 keystores, the `.p12` / `.pfx` files Java and many other tools use. They live in `keystore/<user>/`, alongside the profile's own identity files, which the app never lists and never syncs.

**Create a keystore** with a password of your choosing, **add key pairs** to it, inspect its contents, and use a key to encrypt, decrypt, sign, or verify text and files. Keystores you create are written with a proper work factor for a typed password; only the app's own identity store, whose password is random, uses a reduced one.

## Syncing keys and keystores

Both are synced as files, matched by filename, only to devices you allowed on the pairing. A file with the same name on both sides is replaced by the received copy, and the displaced copy is preserved under Settings → **Replaced Versions**. Deletions do not propagate. The details are on the [Syncing](sync.md#how-pgp-keys-and-keystores-merge) page.

Give the files you create names you would not pick twice. Two devices that each create `work.pfx` are creating different files under one name.
