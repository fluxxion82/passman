package ai.passman.viewmodel.crypt

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.keystore.Decrypt
import ai.passman.domain.keystore.Encrypt
import ai.passman.domain.keystore.GetKeystoreKey
import ai.passman.domain.keystore.SignWithKey
import ai.passman.domain.keystore.VerifySignatureKeystore
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.pgp.ClearSignPgp
import ai.passman.domain.pgp.DecryptAndVerify
import ai.passman.domain.pgp.DecryptPgp
import ai.passman.domain.pgp.EncryptAndSignPgp
import ai.passman.domain.pgp.EncryptPgp
import ai.passman.domain.pgp.GetAllPgpKeys
import ai.passman.domain.pgp.GetPgpKey
import ai.passman.domain.pgp.GetPreferredSigningKey
import ai.passman.domain.pgp.RememberSigningKey
import ai.passman.domain.pgp.VerifyClearSignature
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpDecryption
import ai.passman.domain.pgp.model.PgpKey
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.settings.ShareFile
import ai.passman.logging.KLogger
import ai.passman.logging.Logger
import ai.passman.viewmodel.keystore.crypt.KeystoreCryptViewModel
import ai.passman.viewmodel.pgp.crypt.PgpCryptViewModel
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

/**
 * A registered sink is what makes the crypt screens' logging observable, and a desktop debug build
 * registers one that writes to disk. These pin that no crypt result reaches a sink at all, so the
 * sink's destination stops mattering.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class CryptPlaintextIsNeverLoggedTest {
    private val sink = CapturingLogger()

    private val getKeystoreKey: GetKeystoreKey = mockk(relaxed = true)
    private val encrypt: Encrypt = mockk(relaxed = true)
    private val decrypt: Decrypt = mockk(relaxed = true)
    private val sign: SignWithKey = mockk(relaxed = true)
    private val verifySignatureKeystore: VerifySignatureKeystore = mockk(relaxed = true)

    private val getPgpKey: GetPgpKey = mockk(relaxed = true)
    private val getAllPgpKeys: GetAllPgpKeys = mockk()
    private val getPreferredSigningKey: GetPreferredSigningKey = mockk()
    private val rememberSigningKey: RememberSigningKey = mockk(relaxed = true)
    private val encryptPgp: EncryptPgp = mockk(relaxed = true)
    private val encryptAndSignPgp: EncryptAndSignPgp = mockk(relaxed = true)
    private val decryptPgp: DecryptPgp = mockk(relaxed = true)
    private val clearSign: ClearSignPgp = mockk(relaxed = true)
    private val decryptAndVerifyPgp: DecryptAndVerify = mockk(relaxed = true)
    private val verifyClearSignature: VerifyClearSignature = mockk(relaxed = true)

    private val copyToClipboard: CopyToClipboard = mockk(relaxed = true)
    private val shareFile: ShareFile = mockk(relaxed = true)

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        KLogger.registerLoggers(sink)
        coEvery { getKeystoreKey.invoke(any()) } returns KeystoreKey(
            keyAlias = "signing",
            keyPassword = "",
            keyAlgorithm = KeystoreKeyAlgorithm.RSA,
            supportedActions = CryptAction.entries.toSet(),
        )
        coEvery { getPgpKey.invoke(any()) } returns pgpKeyPair()
        coEvery { getAllPgpKeys.invoke(Unit) } returns flowOf(emptyList())
        coEvery { getPreferredSigningKey.invoke(Unit) } returns null
    }

    @AfterTest
    fun tearDown() {
        KLogger.unregisterLoggers(sink)
        Dispatchers.resetMain()
    }

    @Test
    fun `a keystore decrypt and a keystore signature never reach a log sink`() = runTest {
        coEvery { decrypt.invoke(any()) } returns Outcome.Success(SECRET)
        coEvery { sign.invoke(any()) } returns Outcome.Success(SECRET)

        val decryptVm = keystoreVm(CryptAction.DECRYPT)
        decryptVm.onActionClick()
        assertEquals(SECRET, decryptVm.outputData.value, "the view model still has to produce the result")

        val signVm = keystoreVm(CryptAction.SIGN)
        signVm.onActionClick()
        assertEquals(SECRET, signVm.outputData.value)

        assertNothingLeaked()
    }

    @Test
    fun `a failed keystore action never logs input or exception details`() = runTest {
        coEvery { sign.invoke(any()) } throws IllegalStateException(SECRET)
        val vm = keystoreVm(CryptAction.SIGN)
        vm.onInputTextChanged(SECRET)
        vm.onPasswordChanged(PASSPHRASE)

        vm.onActionClick()

        assertEquals("Signing failed.", vm.errorMessage.value)
        assertNothingLeaked()
    }

    @Test
    fun `pgp encryption, decryption, verification and clear-signing never reach a log sink`() = runTest {
        coEvery { encryptPgp.invoke(any()) } returns Outcome.Success(SECRET)
        val decrypted = PgpDecryption(SECRET, PgpSignatureStatus.Unchecked(listOf(7L)))
        val verified = PgpDecryption(SECRET, PgpSignatureStatus.Verified("ABCD", 7L, "Sender"))
        coEvery { decryptPgp.invoke(any()) } returns Outcome.Success(decrypted)
        coEvery { decryptAndVerifyPgp.invoke(any()) } returns Outcome.Success(verified)
        coEvery { clearSign.invoke(any()) } returns Outcome.Success(SECRET)

        for (action in listOf(CryptAction.ENCRYPT, CryptAction.DECRYPT, CryptAction.DECRYPT_AND_VERIFY, CryptAction.SIGN)) {
            val vm = pgpVm(action)
            vm.onPasswordChanged(PASSPHRASE)
            vm.onActionClick()
            assertEquals(SECRET, vm.outputText.value, "$action still has to produce the result")
        }

        assertTrue(SECRET !in Outcome.Success(verified).toString())
        assertNothingLeaked()
    }

    @Test
    fun `failed pgp decrypt and verify never log the input or passphrase`() = runTest {
        coEvery { decryptPgp.invoke(any()) } returns Outcome.Error("Unlock failed.", PgpFailure.WrongPassword)
        coEvery { decryptAndVerifyPgp.invoke(any()) } returns Outcome.Error("Signature mismatch.", PgpFailure.SignatureMismatch)

        for (action in listOf(CryptAction.DECRYPT, CryptAction.DECRYPT_AND_VERIFY)) {
            val vm = pgpVm(action)
            vm.onInputTextChanged(SECRET)
            vm.onPasswordChanged(PASSPHRASE)
            vm.onActionClick()
            assertTrue(vm.isError.value)
            assertEquals("", vm.outputText.value)
        }

        assertNothingLeaked()
    }

    private fun assertNothingLeaked() {
        assertTrue(sink.messages.none { SECRET in it || PASSPHRASE in it }, "a secret reached the log sink")
    }

    private fun keystoreVm(action: CryptAction) = KeystoreCryptViewModel(
        keystorePath = "/keys",
        keystoreName = "ster.p12",
        keyAlias = "signing",
        initialAction = action,
        initialFileTarget = false,
        getKeystoreKey = getKeystoreKey,
        getKeystore = mockk(),
        endLostSession = mockk(),
        encrypt = encrypt,
        decrypt = decrypt,
        sign = sign,
        verifySignatureKeystore = verifySignatureKeystore,
        encryptAndSignFile = mockk(),
        decryptAndVerifyFile = mockk(),
        copyToClipboard = copyToClipboard,
        shareFile = shareFile,
    )

    private fun pgpVm(action: CryptAction) = PgpCryptViewModel(
        keyId = 42L,
        initialAction = action,
        initialFileTarget = false,
        getPgpKey = getPgpKey,
        getAllPgpKeys = getAllPgpKeys,
        getPreferredSigningKey = getPreferredSigningKey,
        rememberSigningKey = rememberSigningKey,
        encryptPgp = encryptPgp,
        encryptAndSignPgp = encryptAndSignPgp,
        decryptPgp = decryptPgp,
        clearSign = clearSign,
        decryptAndVerifyPgp = decryptAndVerifyPgp,
        verifyClearSignature = verifyClearSignature,
        copyToClipboard = copyToClipboard,
        shareFile = shareFile,
    )

    private fun pgpKeyPair(): PgpKeyPair {
        val publicKey = PgpKey(
            fileName = "public.asc",
            path = "/keys/public.asc",
            type = PgpKeyType.Public,
            keyId = 42L,
            creationTime = 0L,
            expirationTime = null,
            isRevoked = false,
            algorithm = "RSA",
            bitStrength = 4096,
            userIds = listOf(UserId(name = "Ada", email = "ada@example.com", isRevoked = false)),
            fingerprint = "ABCD",
            isMaster = true,
            isSigningKey = true,
            isEncryptionKey = true,
        )
        return PgpKeyPair(
            publicKey = publicKey,
            secretKey = publicKey.copy(
                fileName = "secret.asc",
                path = "/keys/secret.asc",
                type = PgpKeyType.Secret,
            ),
        )
    }

    private class CapturingLogger : Logger {
        val messages = mutableListOf<String>()

        override fun log(
            priority: Logger.Priority,
            explicitTag: String?,
            inferredTag: String,
            message: String?,
            throwable: Throwable?,
            properties: Map<String, String>?
        ) {
            message?.let { messages.add(it) }
            throwable?.let { messages.add(it.stackTraceToString()) }
            properties?.let { messages.add(it.toString()) }
        }
    }

    private companion object {
        const val PASSPHRASE = "pgp-key-passphrase"
        const val SECRET = "correct-horse-battery-staple"
    }
}
