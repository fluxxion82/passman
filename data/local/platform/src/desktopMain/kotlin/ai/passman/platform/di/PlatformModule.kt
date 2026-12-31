package ai.passman.platform.di

import ai.passman.crypto.kdf.JvmPasswordHasher
import ai.passman.crypto.kdf.PasswordHasher
import ai.passman.platform.connectivity.JvmFingerprintService
import ai.passman.platform.keyring.KeyringRepository
import ai.passman.platform.keyring.KeyringStore
import ai.passman.platform.network.K2kIpAddressProvider
import ai.passman.platform.network.IpAddressProvider
import ai.passman.platform.prefs.DesktopEncryptionSettingsFactory
import ai.passman.platform.prefs.BiometricUnlockStore
import ai.passman.platform.prefs.EncryptionSettingsFactory
import ai.passman.platform.prefs.impl.ExpiryAwareClipboardPreferences
import ai.passman.platform.prefs.impl.LocalBiometricUnlockPreferences
import ai.passman.platform.prefs.impl.LocalClipboardPreferences
import ai.passman.platform.prefs.impl.LocalThemePreferences
import ai.passman.platform.repository.FileTransferRepository
import ai.passman.platform.repository.LocalPasswordRepository
import ai.passman.platform.repository.BiometricUnlock
import ai.passman.platform.repository.LocalUserRepository
import ai.passman.platform.repository.PasswordEntryIdentity
import ai.passman.repo.DesktopProfile
import ai.passman.platform.service.BioAuthService
import ai.passman.platform.service.DesktopBioAuthService
import ai.passman.platform.service.mac.DesktopBiometryStateStore
import ai.passman.platform.service.mac.JnaMacSecurityApi
import ai.passman.platform.service.mac.MacosBioAuthService
import ai.passman.platform.service.DesktopQrCodeService
import ai.passman.platform.service.DesktopSettingsService
import ai.passman.platform.service.DesktopSecretExportCleanup
import ai.passman.platform.service.DesktopSystemClipboard
import ai.passman.platform.service.ExpiringClipboard
import ai.passman.platform.crypto.JvmSecureRandomService
import ai.passman.platform.crypto.JvmSha256Service
import ai.passman.platform.crypto.SecureRandomService
import ai.passman.platform.crypto.Sha256Service
import ai.passman.platform.service.JvmKeystoreLifecycle
import ai.passman.platform.service.KeystoreLifecycle
import ai.passman.platform.storage.JvmPasswordDatabaseStorage
import ai.passman.platform.storage.PasswordDatabaseStorage
import ai.passman.platform.recovery.JvmOlderVaultCopiesRepository
import ai.passman.platform.recovery.JvmPortableVaultRecovery
import ai.passman.platform.recovery.JvmPortableVaultRepository
import ai.passman.platform.vault.JvmPortableCmsVaultFormat
import ai.passman.platform.vault.PortableVaultFormat
import ai.passman.domain.settings.repository.OlderVaultCopiesRepository
import ai.passman.domain.settings.repository.PortableVaultRepository
import ai.passman.platform.transfer.JvmPasswordTransferService
import ai.passman.platform.transfer.PasswordTransferService
import ai.passman.domain.base.CoroutineScopeFacade
import ai.passman.domain.initialization.AppInitializer
import ai.passman.domain.connectivity.service.FingerprintService
import ai.passman.domain.password.repository.PasswordRepository
import ai.passman.domain.settings.repository.ClipboardPreferences
import ai.passman.domain.settings.repository.ThemePreferences
import ai.passman.domain.settings.repository.TransferRepository
import ai.passman.domain.password.service.QrCodeService
import ai.passman.domain.settings.service.SettingsService
import ai.passman.domain.user.repository.BiometricUnlockRepository
import ai.passman.domain.user.repository.UserRepository
import com.russhwolf.settings.PreferencesSettings
import com.russhwolf.settings.Settings
import org.koin.dsl.binds
import org.koin.dsl.bind
import org.koin.dsl.module

val platformModule = module {
    includes(commonPlatformModule)

    single<Settings.Factory> { PreferencesSettings.Factory() }
    single<EncryptionSettingsFactory> { DesktopEncryptionSettingsFactory(get()) }

    // The pending clear outlives the screen that copied, so it runs on the app-lifetime scope.
    // Dispatchers.Default is fine here: the AWT clipboard is safe to touch off the EDT.
    //
    // It reads the *store* rather than the ClipboardPreferences binding below, which keeps the
    // graph acyclic: the decorator needs the coordinator, so the coordinator must not need the
    // decorator. Reads are identical either way — the decorator only adds a side effect on write.
    single {
        ExpiringClipboard(
            clipboard = DesktopSystemClipboard(),
            preferences = get<LocalClipboardPreferences>(),
            scope = get<CoroutineScopeFacade>().globalScope,
        )
    }
    single<ClipboardPreferences> {
        ExpiryAwareClipboardPreferences(stored = get<LocalClipboardPreferences>(), clipboard = get())
    }
    single<ThemePreferences> {
        LocalThemePreferences(encryptedFactory = get(), coroutinesContextFacade = get())
    }
    single<SettingsService> { DesktopSettingsService(clipboard = get(), platform = get()) }
    single { DesktopSecretExportCleanup(get(), get(), get<CoroutineScopeFacade>().globalScope) } bind AppInitializer::class
    single<QrCodeService> { DesktopQrCodeService() }
    // Selected by OS, because the shared code above this cannot be: `BioAuthService` is one binding
    // and desktop is three platforms. macOS has a Secure Enclave; Windows Hello would need its own
    // implementation (a signing key, so a different construction entirely); Linux has no way to gate
    // key *use* on a fingerprint at all — `fprintd` can only answer a boolean, which is exactly the
    // design `BioAuthService` was rewritten to forbid. The stub reports `NoHardware`, which hides
    // the setting rather than offering one that can never work.
    single<BioAuthService> {
        if (isMacOs()) {
            val keyNamespace = if (get<DesktopProfile>().isDebug) "debug." else ""
            MacosBioAuthService(
                api = JnaMacSecurityApi(keyNamespace = keyNamespace),
                stateStore = DesktopBiometryStateStore(encryptedFactory = get()),
                coroutinesContextFacade = get(),
                // Both variants carry the same keychain access group — it comes from the
                // entitlement, which is one file — so this is the only thing keeping a debug
                // enrolment from replacing the Enclave key behind a real one of the same name.
                keyNamespace = keyNamespace,
            )
        } else {
            DesktopBioAuthService()
        }
    }
    single<BiometricUnlockStore> {
        LocalBiometricUnlockPreferences(encryptedFactory = get(), coroutinesContextFacade = get())
    }
    single { BiometricUnlock(bioAuthService = get(), store = get()) }
    single { JvmPasswordDatabaseStorage(platform = get()) }
    single<PasswordDatabaseStorage> { get<JvmPasswordDatabaseStorage>() }
    single<KeyringRepository> { KeyringStore(platform = get()) }
    single<KeystoreLifecycle> { JvmKeystoreLifecycle(keystoreClient = get()) }
    single<PasswordTransferService> { JvmPasswordTransferService(client = get()) }
    single<FingerprintService> {
        JvmFingerprintService(
            userPreferences = get(),
            hybridKeyManager = get(),
            mlDsaKeyManager = get(),
        )
    }
    single<IpAddressProvider> { K2kIpAddressProvider(coroutinesContextFacade = get()) }
    single<PasswordHasher> { JvmPasswordHasher() }
    single<SecureRandomService> { JvmSecureRandomService() }
    single { JvmPortableVaultRecovery(platform = get(), random = get()) }
    single<OlderVaultCopiesRepository> {
        JvmOlderVaultCopiesRepository(
            userPreferences = get(),
            recovery = get(),
            storage = get(),
            vaultCipher = get(),
            coroutinesContextFacade = get(),
            entryIdentity = get(),
        )
    }
    single<PortableVaultRepository> {
        JvmPortableVaultRepository(
            userPreferences = get(),
            recovery = get(),
            format = get(),
            storage = get(),
            coroutinesContextFacade = get(),
        )
    }
    single<PortableVaultFormat> { JvmPortableCmsVaultFormat(recovery = get()) }
    single<Sha256Service> { JvmSha256Service() }
    single { PasswordEntryIdentity(sha256 = get()) }

    // Bound under both contracts because it is one object: biometric enrolment has to reach the
    // same credential verification the login path uses, and a second instance would mean a second
    // answer to "is this the master password".
    single {
        LocalUserRepository(
            platform = get(),
            coroutinesContextFacade = get(),
            userPreferences = get(),
            keystoreLifecycle = get(),
            storage = get(),
            passwordHasher = get(),
            secureRandom = get(),
            biometricUnlock = get(),
            keyringRepository = get(),
            vaultCipher = get(),
            portableVaultFormat = get(),
        )
    } binds arrayOf(UserRepository::class, BiometricUnlockRepository::class)
    single<PasswordRepository> {
        LocalPasswordRepository(
            userPreferences = get(),
            coroutinesContextFacade = get(),
            vaultCipher = get(),
            storage = get(),
            transferService = get(),
            entryIdentity = get(),
            portableVaultFormat = get(),
        )
    }
    single<TransferRepository> {
        FileTransferRepository(
            platform = get(),
            coroutineScopeFacade = get(),
            coroutinesContextFacade = get(),
            transferEventPersistence = get(),
            passwordEventPersistence = get(),
            passwordDatabaseStorage = get(),
            pgpEventPersistence = get(),
            keystoreEventPersistence = get(),
            userPreferences = get(),
            ipAddressProvider = get(),
            syncTlsProvider = get(),
            hybridKeyManager = get(),
            mlDsaKeyManager = get(),
            vaultCipher = get(),
            entryIdentity = get(),
            qrPairingSession = get(),
            portableVaultFormat = get(),
        )
    }
}

/**
 * Whether this JVM is on macOS.
 *
 * Deliberately a name check rather than anything cleverer: the alternative is constructing the
 * Secure Enclave binding to find out, and `Native.load` of a framework that does not exist throws
 * from a Koin factory — which would take the whole graph down on Windows and Linux rather than
 * quietly reporting no hardware.
 */
private fun isMacOs(): Boolean =
    System.getProperty("os.name").orEmpty().lowercase().startsWith("mac")
