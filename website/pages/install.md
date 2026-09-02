# Install

## Downloads

Passman 1.0.5 for desktop. The Android app is coming to Google Play; until it is listed, build it from source.

| Platform | File | Size |
| --- | --- | --- |
| macOS | [PassMan-1.0.5.dmg](https://pub-91e36a392a674d6796d6674016be2cf5.r2.dev/PassMan-1.0.5.dmg) | 144 MB |
| Windows | [PassMan-1.0.5.msi](https://pub-91e36a392a674d6796d6674016be2cf5.r2.dev/PassMan-1.0.5.msi) | 133 MB |
| Linux, Debian/Ubuntu on ARM64 | [passman_1.0.5_arm64.deb](https://pub-91e36a392a674d6796d6674016be2cf5.r2.dev/passman_1.0.5_arm64.deb) | 118 MB |

The installers bundle their own Java runtime, so nothing else needs to be installed. Android requires Android 12 or newer. Other Linux distributions and architectures can build from source.

### Verify the download

Compare the SHA-256 of the file you downloaded with the value here. They must match exactly.

| File | SHA-256 |
| --- | --- |
| `PassMan-1.0.5.dmg` | `5fe03784df306555c412889b5fde1520d192d91d01e147912c4f317742aa1bf4` |
| `PassMan-1.0.5.msi` | `53f68eee68294e5bfdc1c82cb6829e09ffb806f9961b5ec5815378ebf00c0c90` |
| `passman_1.0.5_arm64.deb` | `2783258a01a2bb06bd5b7da46808a7bf32918bc795a3c4f307c9c51207007ba5` |

=== "macOS"

    ```bash
    shasum -a 256 ~/Downloads/PassMan-1.0.5.dmg
    ```

=== "Windows"

    ```powershell
    certutil -hashfile PassMan-1.0.5.msi SHA256
    ```

=== "Linux"

    ```bash
    sha256sum passman_1.0.5_arm64.deb
    ```

## Build from source

JDK 17 is required. The `k2k` LAN transfer library is a git submodule, so clone with submodules or the build will not configure.

```bash
git clone --recurse-submodules https://github.com/fluxxion82/passman.git
cd passman
./gradlew :apps:droid:assembleDebug   # Android APK
./gradlew :apps:desk:run              # desktop app, debug variant
```

A desktop build run this way is the **debug** variant. It keeps its data in a separate directory (`~/passman_debug`) with its own preferences and credential-store key, so a development build can never open your real vault. Packaging tasks refuse to build anything but the production variant.

## First run

**Create a profile.** Pick a username and a login password. The username becomes a folder name on disk (`keystore/<user>/`, `pgp/<user>/`), so stick to letters and digits. Passman refuses names that would not make a safe path.

**The login password is not recoverable.** It is the one secret you have to remember. There is no reset, no email, and no server that could help. What the password unlocks is a small per-device keyring; everything else on the device is sealed under that keyring. Lose the password and the keyring stays sealed. The separate [24-word recovery phrase](backup.md#the-recovery-phrase) can still recover the *vault*, but not the sync identity or the PGP keys.

**Biometric unlock** is available on Android (fingerprint or face, through the platform prompt) and on macOS with Touch ID. Turn it on from Settings → Biometric unlock. You will be asked for the login password once so a copy can be sealed to the biometric key. Windows and Linux have no equivalent yet.

**Auto-lock.** The vault locks after 3 minutes without input and asks for the login password (or biometrics) again.

**Clipboard.** Copied passwords are cleared from the clipboard after 30 seconds by default. Settings → Clear Copied Passwords changes the delay or turns it off. Clipboard managers and other apps that read the clipboard are outside Passman's control.

## Where your data lives

| Platform | Data directory |
| --- | --- |
| macOS, Linux | `~/passman` |
| Windows | `%APPDATA%\passman` |
| Android | App-private storage (`/data/data/ai.passman.android/files`). Not readable by other apps, and not reachable without a rooted device. |

Inside it:

```text
<data dir>/
  database/
    <hash>_encrypted_passman.database     the vault, a CMS envelope (see Security model)
    <hash>_encrypted_passman.database.bak previous version, kept by the durable write
    <hash>_encrypted_passman.database.premigration.v2
                                          the pre-1.0 vault, kept once after migration
    tmp/                                  where an inbound sync is staged before merging
  keystore/<user>/
    keyring.pmk                device keyring: the wrapped Device Master Key
    <user>.pfx                 sync identity, RSA-2048 TLS key pair
    hybrid.key                 X25519 + ML-KEM-768 private keys
    mldsa.key                  ML-DSA-65 private key
    portable-recovery.pmk      recovery password, sealed under the keyring
    <user>.recovery.p12        recovery private key; its password is the 24-word phrase
    <user>.recovery.crt        recovery certificate, the vault's recipient and signer
    *.pfx, *.p12               keystores you create with the keystore tools
  keystore/<user>.conflicts/   keystores a sync displaced (Settings → Replaced Versions)
  pgp/<user>/                  OpenPGP keyrings
  pgp/<user>.conflicts/        keyrings a sync displaced
```

`<hash>` is derived from the username. Everything under the data directory is encrypted, but it is your account: see [Backup & restore](backup.md) for what to copy, and [Security model](security.md#where-keys-live) for what protects each file.

The login credential, the list of paired devices, and app settings are **not** in this directory. They are in the platform's protected preference store: the Android Keystore on Android, and on desktop an AES key in the operating system credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service) over Java Preferences.
