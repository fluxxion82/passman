# Install

## Downloads

Download Passman 1.0.8 for your platform below, or [build it from source](#build-from-source).

!!! warning "Updating from 1.0.5 or older"
    Save your recovery phrase, quit Passman and copy the whole [data directory](#where-your-data-lives) before you update. 1.0.8 converts the vault when you first open the password list, and older versions cannot open it afterwards. Going back with that copy works only on the same computer, where your login is still stored.

    Vaults last saved by an older version open outside the app only with the recovery phrase **and** the matching `<user>.recovery.p12`. The phrase and the vault file alone are not enough. See [Vault files and backups made before 1.0.8](recovery.md#vault-files-and-backups-made-before-108).

| Platform | File | Size |
| --- | --- | --- |
| macOS | [PassMan-1.0.8.dmg](https://pub-91e36a392a674d6796d6674016be2cf5.r2.dev/PassMan-1.0.8.dmg) | 143 MB |
| Windows | [PassMan-1.0.8.msi](https://pub-91e36a392a674d6796d6674016be2cf5.r2.dev/PassMan-1.0.8.msi) | 137 MB |
| Linux, Debian/Ubuntu on ARM64 | [passman_1.0.8_arm64.deb](https://pub-91e36a392a674d6796d6674016be2cf5.r2.dev/passman_1.0.8_arm64.deb) | 126 MB |
| Android 12 or newer | [passman-1.0.8.apk](https://github.com/fluxxion82/passman/releases/download/v1.0.8/passman-1.0.8.apk) | 11 MB |

The desktop installers bundle their own Java runtime. Passman also requires a working OS credential store. On Linux, make sure your session has a keyring service available through libsecret. The published Linux package is an ARM64 `.deb`. To build for another architecture, build from source on that architecture or use the Linux packaging helper with the corresponding build platform.

### Install on Android

Passman is not publicly available on Google Play. The signed APK comes from the [GitHub release](https://github.com/fluxxion82/passman/releases/tag/v1.0.8). Open the downloaded file, and allow your browser or file manager to install apps when Android asks.

The app does not update itself. To update, install the newer APK over the old one. Your data stays.

Android accepts an update only if it is signed with the same key. A copy from a Google Play test, or one you built yourself, can have a different key, and Android then refuses the APK. Uninstalling that copy deletes its vault, so [sync](sync.md) everything you want to keep to another device first.

### Verify the download

Compare the SHA-256 of the file you downloaded with the value here. They must match exactly.

| File | SHA-256 |
| --- | --- |
| `PassMan-1.0.8.dmg` | `c1f298c6de93704250ba8b07f080dd3594271769ef11d5a1722c823c010e81b6` |
| `PassMan-1.0.8.msi` | `804c26447215f2ce876a45b1eb8c68918a25d8ec1e6f60db1060f9dfdcdb7368` |
| `passman_1.0.8_arm64.deb` | `d460af0f7303e7aa958753a062932057ae63e1351e61f862167e21bc04de5749` |
| `passman-1.0.8.apk` | `d1b200d563d9f5e738cfc428534702d640c9565940b43c125793c74856074feb` |

=== "macOS"

    ```bash
    shasum -a 256 ~/Downloads/PassMan-1.0.8.dmg
    ```

=== "Windows"

    ```powershell
    certutil -hashfile PassMan-1.0.8.msi SHA256
    ```

=== "Linux"

    ```bash
    sha256sum passman_1.0.8_arm64.deb
    ```

The APK is signed with the certificate whose SHA-256 is `aa48bf3c0d6712649c9826075a04620ee63c5a5b72d5d4b28a59bba15e2911e1`. With the Android SDK build tools you can check that with `apksigner verify --print-certs passman-1.0.8.apk`.

## Build from source

Use JDK 17 for a local build. For Android, install SDK platform `platforms;android-37.2`. The `k2k` LAN transfer library is a git submodule, so clone with submodules.

```bash
git clone --recurse-submodules https://github.com/fluxxion82/passman.git
cd passman
./gradlew :apps:droid:assembleDebug   # Android APK
./gradlew :apps:desk:run              # desktop app, debug variant
```

A desktop build run this way uses the debug variant. It puts its data in `passman_debug` under the same parent directory as the production `passman` directory, with a separate preferences node and credential-store entry. Installer tasks and `createReleaseDistributable` require `-Ppassman.variant=prod`. The Linux helper `scripts/package-deb-docker.sh` builds a `.deb` for the architecture it runs on and accepts `PASSMAN_DEB_PLATFORM=linux/amd64` for an x86-64 build.

## First run

**Create a profile.** Pick a username and a login password, then tap **Sign Up**. Passman trims the username and uses it for the `keystore/<user>/` and `pgp/<user>/` folder names. Use 3–64 ASCII characters, starting and ending with a letter or digit. Inside the name you can also use `.`, `_`, and `-`. The stems `con`, `prn`, `aux`, `nul`, `com1`–`com9`, and `lpt1`–`lpt9` are reserved even with an extension, as are the endings `.conflicts`, `.unbundle-staging`, and `.lock`. These checks ignore case. Use at least 12 characters for the password, leave out your username in any capitalisation, and use more than one distinct character.

**The login password is not recoverable.** Passman has no account reset. If you already set up biometric unlock and the enrolment is still valid, you can still unlock on that device. Your login password opens your device keyring, which protects the sync keys and the record of your recovery secret. For offline recovery of a current vault, keep the vault file and its recovery phrase or password. Older RSA vault backups also need the matching P12. See [The recovery phrase](backup.md#the-recovery-phrase). PGP secret keys and keystores you create have their own passphrases or passwords.

**Biometric unlock** is available on Android with an enrolled strong biometric and on macOS with Touch ID in builds that can use the Secure Enclave key. On a supported device, open **Settings** → **Biometric unlock**, enter your **Master password**, and tap **Turn on**. Passman seals a copy of your login password to the biometric key.

**Auto-lock.** The vault locks after 3 minutes without input and asks for the login password (or biometrics) again.

**Clipboard.** **Settings** → **Clear Copied Passwords** switches automatic clearing on or off. It is on by default and clears a copied password after 30 seconds if it is still on the clipboard. With the setting on, desktop Passman also clears a pending password when you close the window or quit the app. Clipboard managers and other apps that read the clipboard are outside Passman's control.

## Where your data lives

| Platform | Data directory |
| --- | --- |
| macOS, Linux | `~/passman` by default. If `APPDATA` is set, Passman uses the `passman` directory under it. |
| Windows | `%APPDATA%\passman` when `APPDATA` is set, otherwise `passman` in your home directory. |
| Android | The app-private files directory. Android resolves its path. |

Inside it:

```text
<data dir>/
  database/
    <hash>_encrypted_passman.database     the vault, normally CMS AuthEnvelopedData (see Security model)
    <hash>_encrypted_passman.database.bak previous version, kept when the backup write succeeds
    <hash>_encrypted_passman.database.premigration.v2
                                          legacy ciphertext kept before format migration
    <hash>_encrypted_passman.database.premigration.cms-rsa.*
                                          older RSA CMS vault kept before conversion
    <hash>_encrypted_passman.database.unreadable.*
                                          unreadable copy kept before overwrite
    vault.lock                            coordinates writes to the vault
    tmp/                                  where an inbound sync is staged before merging
  keystore/<user>/
    keyring.pmk                device keyring: the wrapped Device Master Key
    keyring.pmk.next           staged keyring during a login password change
    <user>.pfx                 sync identity, RSA-2048 TLS key pair
    <user>.pfx.bak             previous identity store, saved during replacement
    <user>.pfx.lock            coordinates writes to the identity store
    hybrid.key                 X25519 + ML-KEM-768 private keys
    mldsa.key                  ML-DSA-65 private key
    portable-recovery.pmk      recovery secret record, sealed under the keyring
    <user>.recovery.p12        legacy recovery private key, for older vaults
    <user>.recovery.crt        legacy recovery certificate, for older vaults
    portable-recovery.previous  previous P12 if an older app's phrase upgrade was interrupted
    *.pfx, *.p12               your own keystores (new stores are written as .pfx)
  keystore/<user>.conflicts/   displaced keystore versions
  pgp/<user>/                  OpenPGP keyrings
    <name>_public_ring.asc     public ring created by Passman
    <name>_secret_ring.asc     secret ring created alongside it
  pgp/<user>.conflicts/        displaced keyring versions
```

`<hash>` is derived from the username. Passman saves the vault as an encrypted CMS envelope. The sync keys and the recovery secret record are protected through the device keyring. Any legacy recovery P12, your own keystores, and generated secret PGP rings have their own password protection. Public certificates, public PGP rings, and lock files are unencrypted. You can see displaced copies in **Settings** → **Replaced Versions**.

Back up the vault file and the whole `keystore/<user>/` directory, with the recovery secret kept separately. Include `pgp/<user>/` for your PGP keys and the `.conflicts` siblings if you want those displaced versions. See [Backup & restore](backup.md) for instructions and the [Security model](security.md#where-keys-live) for what protects each file.

Passman keeps the login verifier, paired-device list, and app settings in encrypted preferences outside this data directory. Android stores the values in private SharedPreferences and the protecting key in Android Keystore. Desktop stores the values in Java Preferences and the AES key in the OS credential store. Android disables app backup and excludes app data from both cloud backup and device transfer.
