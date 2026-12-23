package ai.passman.viewmodel.keystore.crypt

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.crypto.model.EncryptedData
import ai.passman.domain.exception.Failure
import ai.passman.domain.keystore.Decrypt
import ai.passman.domain.keystore.DecryptAndVerifyFile
import ai.passman.domain.keystore.Encrypt
import ai.passman.domain.keystore.EncryptAndSignFile
import ai.passman.domain.keystore.GetKeystore
import ai.passman.domain.keystore.GetKeystoreKey
import ai.passman.domain.keystore.SignWithKey
import ai.passman.domain.keystore.VerifySignatureKeystore
import ai.passman.domain.keystore.exception.KeystoreFailure
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.keystore.model.SignedEncryptedFile
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.settings.ShareFile
import ai.passman.domain.user.lock.EndLostSession
import ai.passman.viewmodel.password.SecretPickerResult
import ai.passman.viewmodel.password.applyTo
import androidx.lifecycle.ViewModelStore
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext

/**
 * The keystore tool screen can fill its key-password field from the vault. Same contract as the PGP
 * side, deliberately asserted separately: the two screens share a design-layer form but not a view
 * model, so "the field only moves on an explicit selection" has to hold in both places on its own.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class KeystoreCryptViewModelTest {
    private val getKeystoreKey: GetKeystoreKey = mockk(relaxed = true)
    private val getKeystore: GetKeystore = mockk()
    private val endLostSession: EndLostSession = mockk(relaxed = true)
    private val encrypt: Encrypt = mockk(relaxed = true)
    private val decrypt: Decrypt = mockk(relaxed = true)
    private val sign: SignWithKey = mockk(relaxed = true)
    private val verifySignatureKeystore: VerifySignatureKeystore = mockk(relaxed = true)
    private val encryptAndSignFile: EncryptAndSignFile = mockk()
    private val decryptAndVerifyFile: DecryptAndVerifyFile = mockk()
    private val copyToClipboard: CopyToClipboard = mockk(relaxed = true)
    private val shareFile: ShareFile = mockk(relaxed = true)

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        coEvery { getKeystore.invoke(any()) } returns flowOf(KeystoreLookup.Absent)
        coEvery { getKeystoreKey.invoke(any()) } returns key(KeystoreKeyAlgorithm.RSA, CryptAction.entries.toSet())
    }

    private fun key(algorithm: KeystoreKeyAlgorithm, actions: Set<CryptAction>) = KeystoreKey(
        keyAlias = "signing",
        keyPassword = "",
        keyAlgorithm = algorithm,
        supportedActions = actions,
    )

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun newVm(action: CryptAction = CryptAction.DECRYPT) = KeystoreCryptViewModel(
        keystorePath = "/keys",
        keystoreName = "ster.p12",
        keyAlias = "signing",
        initialAction = action,
        initialFileTarget = false,
        getKeystoreKey = getKeystoreKey,
        getKeystore = getKeystore,
        endLostSession = endLostSession,
        encrypt = encrypt,
        decrypt = decrypt,
        sign = sign,
        verifySignatureKeystore = verifySignatureKeystore,
        encryptAndSignFile = encryptAndSignFile,
        decryptAndVerifyFile = decryptAndVerifyFile,
        copyToClipboard = copyToClipboard,
        shareFile = shareFile,
    )

    @Test
    fun restoredToolsCheckMissingKeyForLostSession() = runTest {
        val lookup = CompletableDeferred<KeystoreKey?>()
        coEvery { getKeystoreKey.invoke(any()) } coAnswers { lookup.await() }
        val info = KeyStoreInfo("/keys", "ster.p12", "", emptyList(), KeyStoreType.PKCS12)
        coEvery { getKeystore.invoke(GetKeystore.GetKeystoreRequest(info.path, info.name)) } returns
            flowOf(KeystoreLookup.Found(info, KeystoreFailure.NoSession))
        val vm = newVm()
        vm.onPasswordChanged("password")

        lookup.complete(null)
        runCurrent()

        coVerify(exactly = 1) { endLostSession.invoke(Unit) }
        assertEquals("", vm.aliasPassword.value)
        assertTrue(vm.availableActions.value.isEmpty())
        vm.assertNoResult("missing vault session")
    }

    @Test
    fun failedStoreLookupKeepsReopenGuidance() = runTest {
        coEvery { getKeystoreKey.invoke(any()) } returns null
        coEvery { getKeystore.invoke(any()) } throws IllegalStateException("unavailable")
        val vm = newVm()

        assertTrue(vm.isError.value)
        assertEquals(
            "Could not read this key. Go back to the keystore list and open this keystore again.",
            vm.errorMessage.value,
        )
        coVerify(exactly = 0) { endLostSession.invoke(Unit) }
    }

    @Test
    fun missingSessionDuringOperationClearsPassword() = runTest {
        coEvery { decrypt.invoke(any()) } returns Outcome.Error("Sign in again.", KeystoreFailure.NoSession)
        val vm = newVm()
        vm.onPasswordChanged("password")

        vm.onActionClick()

        coVerify(exactly = 1) { endLostSession.invoke(Unit) }
        assertEquals("", vm.aliasPassword.value)
        assertFalse(vm.isLoading.value)
        vm.assertNoResult("missing vault session")
    }

    @Test
    fun editDiscardsLateMissingSession() = runTest {
        val result = CompletableDeferred<Outcome<String>>()
        coEvery { decrypt.invoke(any()) } coAnswers { result.awaitProviderResult() }
        val vm = newVm()
        vm.onActionClick()
        assertTrue(vm.isLoading.value)

        vm.onPasswordChanged("replacement")
        result.complete(Outcome.Error("Sign in again.", KeystoreFailure.NoSession))
        runCurrent()

        assertEquals("replacement", vm.aliasPassword.value)
        coVerify(exactly = 0) { endLostSession.invoke(Unit) }
        vm.assertNoResult("operation overtaken by an edit")
    }

    @Test
    fun `available actions follow the open entry even when algorithms match`() = runTest {
        val keys = listOf(
            key(KeystoreKeyAlgorithm.RSA, CryptAction.entries.toSet()),
            key(KeystoreKeyAlgorithm.RSA, setOf(CryptAction.ENCRYPT, CryptAction.VERIFY)),
            key(KeystoreKeyAlgorithm.AES, setOf(CryptAction.ENCRYPT, CryptAction.DECRYPT)),
            key(KeystoreKeyAlgorithm.UNKNOWN, setOf(CryptAction.DECRYPT, CryptAction.SIGN)),
            key(KeystoreKeyAlgorithm.UNKNOWN, emptySet()),
        )

        for (entry in keys) {
            coEvery { getKeystoreKey.invoke(any()) } returns entry
            val vm = newVm()

            assertEquals(entry.keyAlgorithm, vm.keystoreKeyAlgorithm.value)
            assertEquals(entry.supportedActions.toList(), vm.availableActions.value)
        }
    }

    @Test
    fun `AES keys offer no signing or verification actions`() = runTest {
        val aes = key(KeystoreKeyAlgorithm.AES, setOf(CryptAction.ENCRYPT, CryptAction.DECRYPT))
        coEvery { getKeystoreKey.invoke(any()) } returns aes

        val actions = newVm().availableActions.value

        assertFalse(CryptAction.SIGN in actions)
        assertFalse(CryptAction.VERIFY in actions)
        assertFalse(CryptAction.ENCRYPT_AND_SIGN in actions)
        assertFalse(CryptAction.DECRYPT_AND_VERIFY in actions)
    }

    @Test
    fun `a loaded key with no capabilities offers no actions or read error`() = runTest {
        coEvery { getKeystoreKey.invoke(any()) } returns key(KeystoreKeyAlgorithm.UNKNOWN, emptySet())
        val vm = newVm()

        assertTrue(vm.availableActions.value.isEmpty())
        assertFalse(vm.isError.value)
        assertNull(vm.errorMessage.value)
    }

    @Test
    fun `a missing key keeps the guidance to reopen the keystore after an edit`() = runTest {
        coEvery { getKeystoreKey.invoke(any()) } returns null
        val vm = newVm()
        val message = "Could not read this key. Go back to the keystore list and open this keystore again."
        assertTrue(vm.availableActions.value.isEmpty())
        assertTrue(vm.isError.value)
        assertEquals(message, vm.errorMessage.value)

        vm.onPasswordChanged("x")

        assertTrue(vm.availableActions.value.isEmpty())
        assertTrue(vm.isError.value)
        assertEquals(message, vm.errorMessage.value)
    }

    @Test
    fun `pending key lookup offers no actions and ignores clicks`() = runTest {
        val lookup = CompletableDeferred<KeystoreKey>()
        coEvery { getKeystoreKey.invoke(any()) } coAnswers { lookup.await() }
        coEvery { sign.invoke(any()) } returns Outcome.Success("signature")
        val vm = newVm(CryptAction.SIGN)
        vm.onInputTextChanged("plain text")
        vm.onPasswordChanged("password")
        val pendingActions = vm.availableActions.value

        vm.onActionClick()
        runCurrent()
        lookup.complete(key(KeystoreKeyAlgorithm.RSA, CryptAction.entries.toSet()))
        runCurrent()

        assertTrue(pendingActions.isEmpty())
        coVerify(exactly = 1) { getKeystoreKey.invoke(any()) }
        coVerify(exactly = 0) { encrypt.invoke(any()) }
        coVerify(exactly = 0) { decrypt.invoke(any()) }
        coVerify(exactly = 0) { sign.invoke(any()) }
        coVerify(exactly = 0) { verifySignatureKeystore.invoke(any()) }
        coVerify(exactly = 0) { encryptAndSignFile.invoke(any()) }
        coVerify(exactly = 0) { decryptAndVerifyFile.invoke(any()) }
        coVerify(exactly = 0) { copyToClipboard.invoke(any()) }
        coVerify(exactly = 0) { shareFile.invoke(any()) }
    }

    @Test
    fun `a trusted certificate cannot run a requested signing action`() = runTest {
        val trusted = key(KeystoreKeyAlgorithm.RSA, setOf(CryptAction.ENCRYPT, CryptAction.VERIFY))
        coEvery { getKeystoreKey.invoke(any()) } returns trusted
        val vm = newVm(CryptAction.SIGN)

        vm.onActionClick()

        coVerify(exactly = 0) { sign.invoke(any()) }
        coVerify(exactly = 0) { encrypt.invoke(any()) }
        coVerify(exactly = 0) { verifySignatureKeystore.invoke(any()) }
        assertFalse(vm.isLoading.value)
    }

    @Test
    fun `a failed key lookup leaves actions disabled and shows a safe error`() = runTest {
        coEvery { getKeystoreKey.invoke(any()) } throws IllegalStateException("/private/keys")
        val vm = newVm()

        vm.onActionClick()

        assertTrue(vm.availableActions.value.isEmpty())
        assertTrue(vm.isError.value)
        assertEquals(
            "Could not read this key. Go back to the keystore list and open this keystore again.",
            vm.errorMessage.value,
        )
        coVerify(exactly = 0) { decrypt.invoke(any()) }
    }

    @Test
    fun `a second click is ignored while signing`() = runTest {
        val signature = CompletableDeferred<String>()
        coEvery { sign.invoke(any()) } coAnswers { Outcome.Success(signature.await()) }
        val vm = newVm(CryptAction.SIGN)

        vm.onActionClick()
        val started = vm.isLoading.value
        vm.onActionClick()
        signature.complete("signature")
        runCurrent()

        assertTrue(started)
        coVerify(exactly = 1) { sign.invoke(any()) }
        assertEquals("signature", vm.outputData.value)
        assertFalse(vm.isLoading.value)
    }

    @Test
    fun `cancelled signing clears loading without reporting an error`() = runTest {
        coEvery { sign.invoke(any()) } throws CancellationException("cancelled")
        val vm = newVm(CryptAction.SIGN)

        vm.onActionClick()

        assertFalse(vm.isLoading.value)
        assertFalse(vm.isError.value)
        assertEquals(null, vm.errorMessage.value)
    }

    @Test
    fun `a signing exception stops loading and allows retry without exposing details`() = runTest {
        val privateDetail = "/private/notes.txt"
        coEvery { sign.invoke(any()) } throws IllegalStateException(privateDetail)
        val vm = newVm(CryptAction.SIGN)
        vm.onInputTextChanged("plain text")
        vm.onPasswordChanged("password")

        vm.onActionClick()
        runCurrent()

        assertFalse(vm.isLoading.value)
        assertTrue(vm.isError.value)
        val message = vm.errorMessage.value.orEmpty()
        assertTrue(message.isNotBlank())
        assertFalse(privateDetail in message)

        coEvery { sign.invoke(any()) } returns Outcome.Success("signature")
        vm.onActionClick()
        runCurrent()

        assertFalse(vm.isLoading.value)
        assertFalse(vm.isError.value)
        assertEquals("signature", vm.outputData.value)
    }

    private fun forEachEdit(testEdit: (String, KeystoreCryptViewModel.() -> Unit) -> Unit) {
        testEdit("file") { onFileSelectedChanged("/replacement.enc") }
        testEdit("signature") { onInputSignatureChanged("replacement signature") }
        testEdit("input text") { onInputTextChanged("replacement text") }
        testEdit("password") { onPasswordChanged("replacement password") }
        testEdit("action") { onActionSelected(CryptAction.ENCRYPT) }
        testEdit("target") { onTargetToggle(!isFileTarget.value) }
        testEdit("salt checkbox") { onSaltIvChecked(true) }
        testEdit("salt text") { onSaltIvChanged("replacement salt") }
        testEdit("salt regeneration") { regenSalt() }
        testEdit("recovery salt checkbox") { onRecoverySaltChecked(true) }
        testEdit("recovery salt text") { onRecoverySaltChanged("earlier salt") }
    }

    private fun KeystoreCryptViewModel.assertNoResult(reason: String) {
        assertEquals("", outputData.value, reason)
        assertNull(outputFilePath.value, reason)
        assertNull(pendingShare.value, reason)
        assertFalse(isError.value, reason)
        assertNull(errorMessage.value, reason)
    }

    @Test
    fun `each edit clears a completed verification verdict immediately`() = runTest {
        coEvery { verifySignatureKeystore.invoke(any()) } returns Outcome.Success(true)

        forEachEdit { name, edit ->
            for (fileTarget in listOf(true, false)) {
                val vm = newVm(CryptAction.VERIFY)
                if (fileTarget) {
                    vm.onTargetToggle(true)
                    vm.onFileSelectedChanged("/original.enc")
                } else {
                    vm.onInputTextChanged("signed text")
                }
                vm.onInputSignatureChanged("signature")
                vm.onActionClick()
                assertEquals("Signature is valid.", vm.outputData.value, "before $name edit")

                vm.edit()

                vm.assertNoResult("after $name edit with fileTarget=$fileTarget")
            }
        }
    }

    @Test
    fun `each edit clears decrypted file output and its pending share immediately`() = runTest {
        coEvery { decrypt.invoke(any()) } returns Outcome.Success("/decrypted.txt")

        forEachEdit { name, edit ->
            val vm = newVm(CryptAction.DECRYPT)
            vm.onTargetToggle(true)
            vm.onFileSelectedChanged("/original.enc")
            vm.onPasswordChanged("password")
            vm.onActionClick()
            vm.onSaveOutputClick()
            assertEquals("/decrypted.txt", vm.outputFilePath.value, "before $name edit")
            assertEquals("/decrypted.txt", vm.pendingShare.value?.filePath, "before $name edit")

            vm.edit()

            vm.assertNoResult("after $name edit")
        }
    }

    @Test
    fun `each edit clears a file verification error immediately`() = runTest {
        val error = Outcome.Error("Malformed signature.", KeystoreFailure.MalformedSignature)
        coEvery { verifySignatureKeystore.invoke(any()) } returns error

        forEachEdit { name, edit ->
            val vm = newVm(CryptAction.VERIFY)
            vm.onTargetToggle(true)
            vm.onFileSelectedChanged("/original.enc")
            vm.onInputSignatureChanged("bad signature")
            vm.onActionClick()
            assertTrue(vm.isError.value, "before $name edit")
            assertEquals("Malformed signature.", vm.errorMessage.value, "before $name edit")

            vm.edit()

            vm.assertNoResult("after $name edit")
        }
    }

    // A provider may return a result even after the caller has cancelled the operation.
    private suspend fun <T> CompletableDeferred<T>.awaitProviderResult(): T =
        withContext(NonCancellable) { await() }

    @Test
    fun `undoing a signature edit still discards a late verdict`() = runTest {
        val verdict = CompletableDeferred<Boolean>()
        coEvery { verifySignatureKeystore.invoke(any()) } coAnswers { Outcome.Success(verdict.awaitProviderResult()) }
        val vm = newVm(CryptAction.VERIFY)
        vm.onInputTextChanged("signed text")
        vm.onInputSignatureChanged("original")
        vm.onActionClick()
        val started = vm.isLoading.value

        vm.onInputSignatureChanged("replacement")
        vm.onInputSignatureChanged("original")
        verdict.complete(true)
        runCurrent()

        assertTrue(started)
        assertEquals("original", vm.inputSignatureData.value)
        vm.assertNoResult("verification completed after an undone signature edit")
        assertFalse(vm.isLoading.value)
    }

    @Test
    fun `changing the file discards a late decryption`() = runTest {
        val decrypted = CompletableDeferred<String>()
        coEvery { decrypt.invoke(any()) } coAnswers { Outcome.Success(decrypted.awaitProviderResult()) }
        val vm = newVm(CryptAction.DECRYPT)
        vm.onTargetToggle(true)
        vm.onFileSelectedChanged("/first.enc")
        vm.onActionClick()
        val started = vm.isLoading.value

        vm.onFileSelectedChanged("/second.enc")
        decrypted.complete("/first.txt")
        runCurrent()
        vm.onSaveOutputClick()

        assertTrue(started)
        vm.assertNoResult("decryption completed after a file edit")
        assertFalse(vm.isLoading.value)
    }

    @Test
    fun `editing the plaintext discards a late encryption`() = runTest {
        val encrypted = CompletableDeferred<EncryptedData>()
        coEvery { encrypt.invoke(any()) } coAnswers { Outcome.Success(encrypted.awaitProviderResult()) }
        val vm = newVm(CryptAction.ENCRYPT)
        vm.onInputTextChanged("first")
        vm.onActionClick()
        val started = vm.isLoading.value

        vm.onInputTextChanged("second")
        encrypted.complete(EncryptedData("stale ciphertext"))
        runCurrent()

        assertTrue(started)
        vm.assertNoResult("encryption completed after a plaintext edit")
        assertFalse(vm.isLoading.value)
    }

    @Test
    fun `a new submission after an edit wins even when the old decrypt finishes last`() = runTest {
        val first = CompletableDeferred<String>()
        coEvery { decrypt.invoke(any()) } coAnswers {
            val request = firstArg<Decrypt.DecryptKeystoreData.DecryptText>()
            Outcome.Success(if (request.cipherText == "first") first.awaitProviderResult() else "new plaintext")
        }
        val vm = newVm(CryptAction.DECRYPT)
        vm.onInputTextChanged("first")
        vm.onActionClick()
        val started = vm.isLoading.value

        vm.onInputTextChanged("second")
        vm.onActionClick()
        runCurrent()
        val beforeOldCompletion = vm.outputData.value
        first.complete("stale plaintext")
        runCurrent()

        assertTrue(started)
        assertEquals("new plaintext", beforeOldCompletion)
        assertEquals("new plaintext", vm.outputData.value)
        assertFalse(vm.isError.value)
        assertNull(vm.errorMessage.value)
        assertFalse(vm.isLoading.value)
    }

    @Test
    fun `failed text verification withholds decrypted text and shows an error`() = runTest {
        val verdict = CompletableDeferred<Boolean>()
        coEvery { decrypt.invoke(any()) } returns Outcome.Success("private plaintext")
        coEvery { verifySignatureKeystore.invoke(any()) } coAnswers { Outcome.Success(verdict.await()) }
        val vm = newVm(CryptAction.DECRYPT_AND_VERIFY)
        vm.onInputTextChanged("ciphertext")
        vm.onInputSignatureChanged("signature")

        vm.onActionClick()
        val duringVerification = vm.outputData.value
        verdict.complete(false)
        runCurrent()

        coVerify(exactly = 1) { verifySignatureKeystore.invoke(any()) }
        assertEquals("", duringVerification)
        assertFalse("private plaintext" in vm.outputData.value)
        assertTrue(vm.isError.value)
        assertFalse(vm.errorMessage.value.isNullOrBlank())
        assertFalse(vm.isLoading.value)
    }

    @Test
    fun `failed text signing withholds ciphertext and shows the signing error`() = runTest {
        coEvery { encrypt.invoke(any()) } returns Outcome.Success(EncryptedData("first ciphertext"))
        coEvery { sign.invoke(any()) } returns Outcome.Success("first signature")
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        vm.onInputTextChanged("plain text")
        vm.onActionClick()
        assertEquals("encrypted:\nfirst ciphertext\n\nsigned:\nfirst signature", vm.outputData.value)

        val signature = CompletableDeferred<Outcome<String>>()
        coEvery { encrypt.invoke(any()) } returns Outcome.Success(EncryptedData("retry ciphertext"))
        coEvery { sign.invoke(any()) } coAnswers { signature.await() }
        vm.onActionClick()
        val duringSigning = vm.outputData.value
        signature.complete(Outcome.Error("Could not sign.", KeystoreFailure.SignFailure))
        runCurrent()

        assertEquals("", duringSigning)
        assertEquals("", vm.outputData.value)
        assertTrue(vm.isError.value)
        assertEquals("Could not sign.", vm.errorMessage.value)
        assertFalse(vm.isLoading.value)
    }

    @Test
    fun `text encryption passes its ciphertext to signing`() = runTest {
        val ciphertext = "Y2lwaGVydGV4dA=="
        coEvery { encrypt.invoke(any()) } returns Outcome.Success(EncryptedData(ciphertext))
        coEvery { sign.invoke(any()) } returns Outcome.Success("signature")
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        vm.onInputTextChanged("plain text")

        vm.onActionClick()

        coVerify(exactly = 1) {
            sign.invoke(match { it is SignWithKey.SignText && it.dataToSign == ciphertext })
        }
        assertTrue(ciphertext in vm.outputData.value)
        assertTrue("signature" in vm.outputData.value)
    }

    @Test
    fun `text decryption passes the entered ciphertext to verification`() = runTest {
        val ciphertext = "Y2lwaGVydGV4dA=="
        coEvery { decrypt.invoke(any()) } returns Outcome.Success("plain text")
        coEvery { verifySignatureKeystore.invoke(any()) } returns Outcome.Success(true)
        val vm = newVm(CryptAction.DECRYPT_AND_VERIFY)
        vm.onInputTextChanged(ciphertext)
        vm.onInputSignatureChanged("signature")

        vm.onActionClick()

        coVerify(exactly = 1) {
            verifySignatureKeystore.invoke(
                match {
                    it is VerifySignatureKeystore.VerifySignText && it.data == ciphertext && it.signature == "signature"
                },
            )
        }
        assertTrue("plain text" in vm.outputData.value)
        assertFalse(vm.isError.value)
    }

    @Test
    fun `editing the password during text encryption prevents stale signing`() = runTest {
        val encrypted = CompletableDeferred<EncryptedData>()
        coEvery { encrypt.invoke(any()) } coAnswers { Outcome.Success(encrypted.awaitProviderResult()) }
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        vm.onInputTextChanged("message")
        vm.onPasswordChanged("original")
        vm.onActionClick()

        vm.onPasswordChanged("replacement")
        encrypted.complete(EncryptedData("stale ciphertext"))
        runCurrent()

        coVerify(exactly = 1) { encrypt.invoke(any()) }
        coVerify(exactly = 0) { sign.invoke(any()) }
        vm.assertNoResult("after changing the signing password")
        assertFalse(vm.isLoading.value)
    }

    @Test
    fun `a late failure cannot stop the replacement run or show an error`() = runTest {
        val first = CompletableDeferred<Outcome<String>>()
        val second = CompletableDeferred<Outcome<String>>()
        coEvery { decrypt.invoke(any()) } coAnswers {
            val request = firstArg<Decrypt.DecryptKeystoreData.DecryptText>()
            if (request.cipherText == "first") first.awaitProviderResult() else second.await()
        }
        val vm = newVm()
        vm.onInputTextChanged("first")
        vm.onActionClick()
        vm.onInputTextChanged("second")
        vm.onActionClick()

        first.complete(Outcome.Error("Old error.", KeystoreFailure.DecryptFailure))
        runCurrent()
        assertTrue(vm.isLoading.value)
        vm.assertNoResult("while the replacement is running")

        second.complete(Outcome.Success("new plaintext"))
        runCurrent()
        assertFalse(vm.isLoading.value)
        assertEquals("new plaintext", vm.outputData.value)
    }

    @Test
    fun `a late share failure cannot restore an error after editing`() = runTest {
        val shared = CompletableDeferred<Boolean>()
        coEvery { shareFile.invoke(any()) } coAnswers { shared.await() }
        coEvery { decrypt.invoke(any()) } returns Outcome.Success("/plain")
        val vm = newVm()
        vm.onTargetToggle(true)
        vm.onFileSelectedChanged("/encrypted")
        vm.onActionClick()
        vm.onSaveOutputClick()
        vm.onShareConfirmed()

        vm.onFileSelectedChanged("/other")
        shared.complete(false)
        runCurrent()

        coVerify(exactly = 1) { shareFile.invoke(any()) }
        vm.assertNoResult("after an obsolete share failed")
    }

    @Test
    fun `a late share failure cannot add an error to an unchanged input retry`() = runTest {
        val shared = CompletableDeferred<Boolean>()
        coEvery { shareFile.invoke(any()) } coAnswers { shared.await() }
        coEvery { decrypt.invoke(any()) } returns Outcome.Success("/first")
        val vm = fileVm(CryptAction.DECRYPT)
        vm.onActionClick()
        vm.onSaveOutputClick()
        vm.onShareConfirmed()

        coEvery { decrypt.invoke(any()) } returns Outcome.Success("/second")
        vm.onActionClick()
        assertEquals("/second", vm.outputFilePath.value)
        shared.complete(false)
        runCurrent()

        coVerify(exactly = 1) { shareFile.invoke(match { it.filePath == "/first" }) }
        assertEquals("/second", vm.outputData.value)
        assertEquals("/second", vm.outputFilePath.value)
        assertFalse(vm.isError.value)
        assertNull(vm.errorMessage.value)
    }

    @Test
    fun `plain verify still displays a negative verdict`() = runTest {
        coEvery { verifySignatureKeystore.invoke(any()) } returns Outcome.Success(false)
        val vm = newVm(CryptAction.VERIFY)
        vm.onInputTextChanged("text")
        vm.onInputSignatureChanged("signature")

        vm.onActionClick()

        assertEquals("Signature is not valid.", vm.outputData.value)
        assertFalse(vm.isError.value)
    }

    private val originalSalt = "  café 雪  "
    private val earlierSalt = "  cafe\u0301 雪  "
    private val expectedSalts = listOf(originalSalt, "", originalSalt)
    private val expectedRecoverySalts = listOf(originalSalt, earlierSalt, originalSalt)

    private fun submitWithSaltToggled(
        action: CryptAction,
        fileTarget: Boolean = false,
        recovery: Boolean = false,
    ) {
        val entry = if (action == CryptAction.ENCRYPT || action == CryptAction.DECRYPT) {
            key(KeystoreKeyAlgorithm.AES, setOf(CryptAction.ENCRYPT, CryptAction.DECRYPT))
        } else {
            key(KeystoreKeyAlgorithm.RSA, CryptAction.entries.toSet())
        }
        coEvery { getKeystoreKey.invoke(any()) } returns entry
        val vm = newVm(action)
        if (fileTarget) {
            vm.onTargetToggle(true)
            vm.onFileSelectedChanged("/input.bin")
        } else {
            vm.onInputTextChanged("input")
        }
        vm.onPasswordChanged("password")
        if (action == CryptAction.DECRYPT_AND_VERIFY) vm.onInputSignatureChanged("signature")
        assertFalse(vm.useRecoverySalt.value)
        assertEquals("", vm.recoverySalt.value)

        vm.onSaltIvChecked(true)
        vm.onSaltIvChanged(originalSalt)
        vm.onActionClick()
        vm.onSaltIvChecked(false)
        if (recovery) {
            vm.onRecoverySaltChecked(true)
            vm.onRecoverySaltChanged(earlierSalt)
        }
        vm.onActionClick()
        vm.onSaltIvChecked(true)
        assertEquals(originalSalt, vm.saltIv.value)
        vm.onActionClick()
    }

    @Test
    fun `text encryption sends the exact salt only while checked`() = runTest {
        val requests = mutableListOf<Encrypt.EncryptKeystoreData.EncryptText>()
        coEvery { encrypt.invoke(capture(requests)) } returns Outcome.Success(EncryptedData("ciphertext"))

        submitWithSaltToggled(CryptAction.ENCRYPT)

        assertEquals(expectedSalts, requests.map { it.salt })
    }

    @Test
    fun `text decryption sends the exact salt only while checked`() = runTest {
        val requests = mutableListOf<Decrypt.DecryptKeystoreData.DecryptText>()
        coEvery { decrypt.invoke(capture(requests)) } returns Outcome.Success("plaintext")

        submitWithSaltToggled(CryptAction.DECRYPT)

        assertEquals(expectedSalts, requests.map { it.cipherSalt })
    }

    @Test
    fun `file encryption sends the exact salt only while checked`() = runTest {
        val requests = mutableListOf<Encrypt.EncryptKeystoreData.EncryptFile>()
        coEvery { encrypt.invoke(capture(requests)) } returns Outcome.Success(EncryptedData("/encrypted"))

        submitWithSaltToggled(CryptAction.ENCRYPT, fileTarget = true)

        assertEquals(expectedSalts, requests.map { it.salt })
    }

    @Test
    fun `file decryption sends the exact salt only while checked`() = runTest {
        val requests = mutableListOf<Decrypt.DecryptKeystoreData.DecryptFile>()
        coEvery { decrypt.invoke(capture(requests)) } returns Outcome.Success("/decrypted")

        submitWithSaltToggled(CryptAction.DECRYPT, fileTarget = true)

        assertEquals(expectedSalts, requests.map { it.cipherSalt })
    }

    @Test
    fun `text encrypt and sign sends the exact salt only while checked`() = runTest {
        val requests = mutableListOf<Encrypt.EncryptKeystoreData.EncryptText>()
        coEvery { encrypt.invoke(capture(requests)) } returns Outcome.Success(EncryptedData("ciphertext"))
        coEvery { sign.invoke(any()) } returns Outcome.Success("signature")

        submitWithSaltToggled(CryptAction.ENCRYPT_AND_SIGN)

        assertEquals(expectedSalts, requests.map { it.salt })
    }

    @Test
    fun `text decrypt and verify sends the exact salt only while checked`() = runTest {
        val requests = mutableListOf<Decrypt.DecryptKeystoreData.DecryptText>()
        coEvery { decrypt.invoke(capture(requests)) } returns Outcome.Success("plaintext")
        coEvery { verifySignatureKeystore.invoke(any()) } returns Outcome.Success(true)

        submitWithSaltToggled(CryptAction.DECRYPT_AND_VERIFY)

        assertEquals(expectedSalts, requests.map { it.cipherSalt })
    }

    @Test
    fun `text decryption uses the exact recovery salt only when cipher salt is off`() = runTest {
        val requests = mutableListOf<Decrypt.DecryptKeystoreData.DecryptText>()
        coEvery { decrypt.invoke(capture(requests)) } returns Outcome.Success("plaintext")

        submitWithSaltToggled(CryptAction.DECRYPT, recovery = true)

        assertEquals(expectedRecoverySalts, requests.map { it.cipherSalt })
    }

    @Test
    fun `file decryption uses the exact recovery salt only when cipher salt is off`() = runTest {
        val requests = mutableListOf<Decrypt.DecryptKeystoreData.DecryptFile>()
        coEvery { decrypt.invoke(capture(requests)) } returns Outcome.Success("/decrypted")

        submitWithSaltToggled(CryptAction.DECRYPT, fileTarget = true, recovery = true)

        assertEquals(expectedRecoverySalts, requests.map { it.cipherSalt })
    }

    @Test
    fun `text decrypt and verify uses the exact recovery salt only when cipher salt is off`() = runTest {
        val requests = mutableListOf<Decrypt.DecryptKeystoreData.DecryptText>()
        coEvery { decrypt.invoke(capture(requests)) } returns Outcome.Success("plaintext")
        coEvery { verifySignatureKeystore.invoke(any()) } returns Outcome.Success(true)

        submitWithSaltToggled(CryptAction.DECRYPT_AND_VERIFY, recovery = true)

        assertEquals(expectedRecoverySalts, requests.map { it.cipherSalt })
    }

    @Test
    fun `file decrypt and verify uses the exact recovery salt only when cipher salt is off`() = runTest {
        val requests = mutableListOf<DecryptAndVerifyFile.Request>()
        coEvery { decryptAndVerifyFile.invoke(capture(requests)) } returns Outcome.Success("/decrypted")

        submitWithSaltToggled(CryptAction.DECRYPT_AND_VERIFY, fileTarget = true, recovery = true)

        assertEquals(expectedRecoverySalts, requests.map { it.cipherSalt })
    }

    @Test
    fun `encryption never sends the recovery salt`() = runTest {
        val requests = mutableListOf<Encrypt.EncryptKeystoreData>()
        val combinedFiles = mutableListOf<EncryptAndSignFile.Request>()
        coEvery { encrypt.invoke(capture(requests)) } returns Outcome.Success(EncryptedData("encrypted"))
        coEvery { sign.invoke(any()) } returns Outcome.Success("signature")
        val signed = SignedEncryptedFile(EncryptedData("/encrypted", "nonce"), "signature")
        coEvery { encryptAndSignFile.invoke(capture(combinedFiles)) } returns Outcome.Success(signed)

        for ((action, file) in listOf(
            CryptAction.ENCRYPT to false,
            CryptAction.ENCRYPT to true,
            CryptAction.ENCRYPT_AND_SIGN to false,
        )) {
            requests.clear()
            submitWithSaltToggled(action, fileTarget = file, recovery = true)
            val salts = requests.map {
                when (it) {
                    is Encrypt.EncryptKeystoreData.EncryptText -> it.salt
                    is Encrypt.EncryptKeystoreData.EncryptFile -> it.salt
                }
            }
            assertEquals(expectedSalts, salts, "$action with fileTarget=$file")
        }

        submitWithSaltToggled(CryptAction.ENCRYPT_AND_SIGN, fileTarget = true, recovery = true)
        assertEquals(expectedSalts, combinedFiles.map { it.cipherSalt })
    }

    @Test
    fun `editing or disabling recovery clears the previous result immediately`() = runTest {
        val requests = mutableListOf<Decrypt.DecryptKeystoreData.DecryptText>()
        coEvery { decrypt.invoke(capture(requests)) } returns Outcome.Success("plaintext")
        coEvery { getKeystoreKey.invoke(any()) } returns
            key(KeystoreKeyAlgorithm.AES, setOf(CryptAction.ENCRYPT, CryptAction.DECRYPT))
        val vm = newVm(CryptAction.DECRYPT)
        vm.onInputTextChanged("ciphertext")
        vm.onRecoverySaltChecked(true)
        vm.onRecoverySaltChanged(earlierSalt)
        vm.onActionClick()
        assertEquals("plaintext", vm.outputData.value)

        vm.onRecoverySaltChanged("replacement")
        vm.assertNoResult("after editing the original salt")
        vm.onActionClick()
        assertEquals("plaintext", vm.outputData.value)

        vm.onRecoverySaltChecked(false)
        vm.assertNoResult("after disabling recovery")
        vm.onActionClick()
        assertEquals(listOf(earlierSalt, "replacement", ""), requests.map { it.cipherSalt })
    }

    @Test
    fun `failed recovery reports the error without retrying another salt`() = runTest {
        val requests = mutableListOf<Decrypt.DecryptKeystoreData.DecryptText>()
        val error = Outcome.Error("Could not decrypt this message.", KeystoreFailure.DecryptFailure)
        coEvery { decrypt.invoke(capture(requests)) } returns error
        coEvery { getKeystoreKey.invoke(any()) } returns
            key(KeystoreKeyAlgorithm.AES, setOf(CryptAction.ENCRYPT, CryptAction.DECRYPT))
        val vm = newVm(CryptAction.DECRYPT)
        vm.onInputTextChanged("ciphertext")
        vm.onSaltIvChanged(originalSalt)
        vm.onRecoverySaltChecked(true)
        vm.onRecoverySaltChanged(earlierSalt)

        vm.onActionClick()
        runCurrent()

        coVerify(exactly = 1) { decrypt.invoke(any()) }
        assertEquals(earlierSalt, requests.single().cipherSalt)
        assertTrue(vm.isError.value)
        assertEquals(error.message, vm.errorMessage.value)
        assertEquals("", vm.outputData.value)
    }

    private fun fileVm(action: CryptAction) = newVm(action).apply {
        onTargetToggle(true)
        onFileSelectedChanged("/input.bin")
        onPasswordChanged("password")
        onSaltIvChecked(true)
        onSaltIvChanged("salt")
    }

    @Test
    fun `file encryption and signing share only the published result`() = runTest {
        val request = EncryptAndSignFile.Request("/keys", "ster.p12", "signing", "password", "salt", "/input.bin")
        val result = CompletableDeferred<SignedEncryptedFile>()
        coEvery { encryptAndSignFile.invoke(request) } coAnswers { Outcome.Success(result.await()) }
        val vm = fileVm(CryptAction.ENCRYPT_AND_SIGN)

        vm.onActionClick()
        vm.onSaveOutputClick()
        vm.assertNoResult("before signing completes")
        result.complete(SignedEncryptedFile(EncryptedData("/encrypted", "nonce"), "signature"))
        runCurrent()

        coVerify(exactly = 1) { encryptAndSignFile.invoke(request) }
        coVerify(exactly = 0) { encrypt.invoke(any()) }
        coVerify(exactly = 0) { sign.invoke(any()) }
        assertEquals("encrypted:\n/encrypted\n\nsigned:\nsignature", vm.outputData.value)
        assertEquals("/encrypted", vm.outputFilePath.value)
        vm.onSaveOutputClick()
        assertEquals("/encrypted", vm.pendingShare.value?.filePath)

        coEvery { encryptAndSignFile.invoke(request) } returns Outcome.Error("Signing failed.", KeystoreFailure.SignFailure)
        vm.onActionClick()
        vm.onSaveOutputClick()
        assertEquals("", vm.outputData.value)
        assertNull(vm.outputFilePath.value)
        assertNull(vm.pendingShare.value)
        assertTrue(vm.isError.value)
        assertEquals("Signing failed.", vm.errorMessage.value)
    }

    @Test
    fun `file decryption and verification share only the verified result`() = runTest {
        val request = DecryptAndVerifyFile.Request(
            "/keys", "ster.p12", "signing", "password", "salt", "/input.bin", "signature",
        )
        val result = CompletableDeferred<String>()
        coEvery { decryptAndVerifyFile.invoke(request) } coAnswers { Outcome.Success(result.await()) }
        val vm = fileVm(CryptAction.DECRYPT_AND_VERIFY)
        vm.onInputSignatureChanged("signature")

        vm.onActionClick()
        vm.onSaveOutputClick()
        vm.assertNoResult("before verification completes")
        result.complete("/decrypted")
        runCurrent()

        coVerify(exactly = 1) { decryptAndVerifyFile.invoke(request) }
        coVerify(exactly = 0) { decrypt.invoke(any()) }
        coVerify(exactly = 0) { verifySignatureKeystore.invoke(any()) }
        assertEquals("decrypted:\n/decrypted\n\nverified:\ntrue", vm.outputData.value)
        assertEquals("/decrypted", vm.outputFilePath.value)
        vm.onSaveOutputClick()
        assertEquals("/decrypted", vm.pendingShare.value?.filePath)

        val error = Outcome.Error("Invalid signature.", KeystoreFailure.SignatureNotValid)
        coEvery { decryptAndVerifyFile.invoke(request) } returns error
        vm.onActionClick()
        vm.onSaveOutputClick()
        assertEquals("", vm.outputData.value)
        assertNull(vm.outputFilePath.value)
        assertNull(vm.pendingShare.value)
        assertTrue(vm.isError.value)
        assertEquals(error.message, vm.errorMessage.value)
    }

    @Test
    fun `changing the signature discards a late combined file result`() = runTest {
        val result = CompletableDeferred<String>()
        coEvery { decryptAndVerifyFile.invoke(any()) } coAnswers { Outcome.Success(result.awaitProviderResult()) }
        val vm = fileVm(CryptAction.DECRYPT_AND_VERIFY)
        vm.onInputSignatureChanged("original")
        vm.onActionClick()

        vm.onInputSignatureChanged("replacement")
        result.complete("/stale")
        runCurrent()
        vm.onSaveOutputClick()

        coVerify(exactly = 1) { decryptAndVerifyFile.invoke(match { it.signature == "original" }) }
        vm.assertNoResult("after editing a file signature")
        assertFalse(vm.isLoading.value)
    }

    @Test
    fun `selecting an action clears text and signature inputs along with the previous crypt result and error`() = runTest {
        val vm = newVm()
        vm.inputText.value = "old ciphertext"
        vm.inputSignatureData.value = "old signature"
        vm.outputData.value = "old result"
        vm.isError.value = true
        vm.errorMessage.value = "old error"

        vm.onActionSelected(CryptAction.ENCRYPT)

        assertEquals(CryptAction.ENCRYPT, vm.action.value)
        assertEquals("", vm.inputText.value)
        assertEquals("", vm.inputSignatureData.value)
        assertEquals("", vm.outputData.value)
        assertEquals(false, vm.isError.value)
        assertEquals(null, vm.errorMessage.value)
    }

    @Test
    fun `changing between text and file clears text and signature inputs along with the previous crypt result and error`() = runTest {
        val vm = newVm()
        vm.inputText.value = "old ciphertext"
        vm.inputSignatureData.value = "old signature"
        vm.outputData.value = "old result"
        vm.isError.value = true
        vm.errorMessage.value = "old error"

        vm.onTargetToggle(true)

        assertEquals(true, vm.isFileTarget.value)
        assertEquals("", vm.inputText.value)
        assertEquals("", vm.inputSignatureData.value)
        assertEquals("", vm.outputData.value)
        assertEquals(false, vm.isError.value)
        assertEquals(null, vm.errorMessage.value)
    }

    @Test
    fun `a failed decrypt shows its message and falls back to an action sentence when blank`() = runTest {
        coEvery { decrypt.invoke(any()) } returns Outcome.Error("wrong passphrase", Failure.NetworkConnection())
        val vm = newVm()

        vm.onActionClick()

        assertEquals(true, vm.isError.value)
        assertEquals("wrong passphrase", vm.errorMessage.value)
        assertEquals("", vm.outputData.value)

        coEvery { decrypt.invoke(any()) } returns Outcome.Error("", Failure.NetworkConnection())

        vm.onActionClick()

        assertEquals("Decryption failed.", vm.errorMessage.value)
    }

    @Test
    fun `editing input or password clears the crypt error message`() = runTest {
        coEvery { decrypt.invoke(any()) } returns Outcome.Error("wrong passphrase", Failure.NetworkConnection())
        val vm = newVm()

        vm.onActionClick()
        vm.onInputTextChanged("corrected ciphertext")

        assertEquals(false, vm.isError.value)
        assertEquals(null, vm.errorMessage.value)

        vm.onActionClick()
        vm.onPasswordChanged("corrected password")

        assertEquals(false, vm.isError.value)
        assertEquals(null, vm.errorMessage.value)
    }

    @Test
    fun `a picked saved password replaces whatever was typed in the alias password field`() = runTest {
        val vm = newVm()
        vm.onPasswordChanged("typed-by-hand")

        SecretPickerResult.Selected("keystore-vault-secret").applyTo(vm::onPasswordChanged)

        assertEquals("keystore-vault-secret", vm.aliasPassword.value)
    }

    /**
     * The negative that matters: backing out of the picker is not an edit. A cancel that blanked
     * the alias password would silently break the next signing run with a wrong-password error the
     * user had no reason to expect.
     */
    @Test
    fun `cancelling the picker leaves the typed alias password exactly as it was`() = runTest {
        val vm = newVm()
        vm.onPasswordChanged("typed-by-hand")

        SecretPickerResult.Cancelled.applyTo(vm::onPasswordChanged)

        assertEquals("typed-by-hand", vm.aliasPassword.value)
    }

    /** Cancelling after a fill must not undo the fill either. */
    @Test
    fun `cancelling a second picker session leaves the filled alias password in place`() = runTest {
        val vm = newVm(action = CryptAction.SIGN)
        SecretPickerResult.Selected("first-choice").applyTo(vm::onPasswordChanged)

        SecretPickerResult.Cancelled.applyTo(vm::onPasswordChanged)

        assertEquals("first-choice", vm.aliasPassword.value)
    }

    @Test
    fun `onCleared drops the alias password the picker filled in`() = runTest {
        val vm = newVm()
        SecretPickerResult.Selected("keystore-vault-secret").applyTo(vm::onPasswordChanged)
        assertEquals("keystore-vault-secret", vm.aliasPassword.value)

        ViewModelStore().apply { put("keystore-crypt", vm) }.clear()

        assertEquals("", vm.aliasPassword.value)
    }

    @Test
    fun `onCleared drops a hand-typed alias password too`() = runTest {
        val vm = newVm(action = CryptAction.ENCRYPT_AND_SIGN)
        vm.onPasswordChanged("typed-by-hand")

        ViewModelStore().apply { put("keystore-crypt", vm) }.clear()

        assertEquals("", vm.aliasPassword.value)
    }

    @Test
    fun `filling the field from the vault never touches the clipboard`() = runTest {
        val vm = newVm()

        SecretPickerResult.Selected("keystore-vault-secret").applyTo(vm::onPasswordChanged)

        coVerify(exactly = 0) { copyToClipboard.invoke(any()) }
    }

    /**
     * The layer rule, pinned structurally — see the PGP twin for the reasoning. `String` is allowed
     * because this screen is addressed by keystore path, name and alias.
     */
    @Test
    fun `the crypt view model is built from domain use cases only`() {
        // Synthetics are the compiler's default-argument bridges, not the declared surface.
        val parameterTypes = KeystoreCryptViewModel::class.java.declaredConstructors
            .filterNot { it.isSynthetic }
            .single()
            .parameterTypes

        val foreign = parameterTypes.filterNot {
            it.isPrimitive || it == String::class.java || it.name.startsWith("ai.passman.domain.")
        }

        assertEquals(emptyList(), foreign.map { it.name })
    }
}
