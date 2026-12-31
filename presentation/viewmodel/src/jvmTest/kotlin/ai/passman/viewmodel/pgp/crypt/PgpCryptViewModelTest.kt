package ai.passman.viewmodel.pgp.crypt

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.model.CryptAction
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
import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.domain.pgp.model.PgpKeyType
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.domain.pgp.model.PgpVerifiedText
import ai.passman.domain.pgp.model.UserId
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.settings.ShareFile
import ai.passman.viewmodel.password.SecretPickerResult
import ai.passman.viewmodel.password.applyTo
import androidx.lifecycle.ViewModelStore
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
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
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext

/**
 * The PGP tool screen can fill its key-password field from the vault. This pins the half of that
 * contract the view model owns: the field moves on an explicit selection and on nothing else, and
 * the secret does not outlive the screen.
 *
 * The picker itself is deliberately absent from this view model's surface — see
 * [`the crypt view model is built from domain use cases only`]. The screen collects the picker's
 * one-shot result and routes it through [applyTo] into the same `onPasswordChanged` setter the
 * keyboard uses, so the routing tested here is the production routing.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PgpCryptViewModelTest {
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
    private val verified = PgpSignatureStatus.Verified("ABCD", 7L, "Sender")

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        coEvery { getPgpKey.invoke(any()) } returns null
        coEvery { getAllPgpKeys.invoke(Unit) } returns flowOf(emptyList())
        coEvery { getPreferredSigningKey.invoke(Unit) } returns null
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun newVm(action: CryptAction = CryptAction.DECRYPT) = PgpCryptViewModel(
        keyId = OPENED_KEY_ID,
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

    private fun keyPair(withSecretKey: Boolean, keyId: Long = OPENED_KEY_ID): PgpKeyPair {
        val publicKey = PgpKey(
            fileName = "$keyId-public.asc",
            path = "/keys/$keyId-public.asc",
            type = PgpKeyType.Public,
            keyId = keyId,
            creationTime = 0L,
            expirationTime = null,
            isRevoked = false,
            algorithm = "RSA",
            bitStrength = 4096,
            userIds = listOf(UserId(name = "Ada", email = "ada@example.com", isRevoked = false)),
            fingerprint = "ABCD$keyId",
            isMaster = true,
            isSigningKey = true,
            isEncryptionKey = true,
        )
        return PgpKeyPair(
            publicKey = publicKey,
            secretKey = publicKey.copy(
                fileName = "$keyId-secret.asc",
                path = "/keys/$keyId-secret.asc",
                type = PgpKeyType.Secret,
            ).takeIf { withSecretKey },
        )
    }

    private fun stubKeys(
        opened: PgpKeyPair,
        vararg keys: PgpKeyPair,
        preferredFingerprint: String? = null,
        openedLast: Boolean = false,
    ) {
        val ordered = if (openedLast) keys.toList() + opened else listOf(opened) + keys
        coEvery { getPgpKey.invoke(OPENED_KEY_ID) } returns opened
        coEvery { getAllPgpKeys.invoke(Unit) } returns flowOf(ordered)
        coEvery { getPreferredSigningKey.invoke(Unit) } returns preferredFingerprint
    }

    @Test
    fun `public keys offer encrypt and verify while secret keys offer all crypt actions`() = runTest {
        coEvery { getPgpKey.invoke(any()) } returns keyPair(withSecretKey = false)
        val publicKeyVm = newVm()

        assertEquals(listOf(CryptAction.ENCRYPT, CryptAction.VERIFY), publicKeyVm.availableActions.value)

        stubKeys(keyPair(withSecretKey = true))
        val secretKeyVm = newVm()

        assertEquals(CryptAction.entries.toList(), secretKeyVm.availableActions.value)
    }

    @Test
    fun `a public only key offers encrypt and sign when another key can sign`() = runTest {
        val opened = keyPair(withSecretKey = false)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(opened, signer)

        val vm = newVm(CryptAction.ENCRYPT)

        assertEquals(listOf(CryptAction.ENCRYPT, CryptAction.VERIFY, CryptAction.ENCRYPT_AND_SIGN), vm.availableActions.value)
        assertEquals(listOf(signer), vm.signingKeys.value)
    }

    @Test
    fun `a list of public only keys offers encrypt and verify`() = runTest {
        stubKeys(keyPair(withSecretKey = false), keyPair(withSecretKey = false, keyId = 7L))

        val vm = newVm(CryptAction.ENCRYPT)

        assertEquals(listOf(CryptAction.ENCRYPT, CryptAction.VERIFY), vm.availableActions.value)
        assertTrue(vm.signingKeys.value.isEmpty())
    }

    @Test
    fun `an encryption only secret can decrypt but cannot sign`() = runTest {
        val opened = keyPair(true).copy(canSign = false)
        stubKeys(opened)

        val vm = newVm(CryptAction.ENCRYPT)

        assertTrue(CryptAction.DECRYPT in vm.availableActions.value)
        assertFalse(CryptAction.SIGN in vm.availableActions.value)
        assertFalse(CryptAction.ENCRYPT_AND_SIGN in vm.availableActions.value)
        assertTrue(vm.signingKeys.value.isEmpty())
    }

    @Test
    fun `replacing the signer with the same ID requires explicit reselection`() = runTest {
        val opened = keyPair(false)
        val signer = keyPair(true, 7L)
        val replacement = signer.copy(
            publicKey = signer.publicKey.copy(fingerprint = "NEW"),
            secretKey = signer.secretKey!!.copy(fingerprint = "NEW"),
        )
        stubKeys(opened, preferredFingerprint = signer.publicKey.fingerprint)
        val keys = MutableStateFlow(listOf(opened, signer))
        coEvery { getAllPgpKeys.invoke(Unit) } returns keys.take(3)
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        vm.onPasswordChanged("old")
        keys.value = listOf(opened, replacement)
        keys.value = listOf(replacement, opened)
        runCurrent()

        assertNull(vm.selectedSigningKey.value)
        assertEquals("", vm.keyPassword.value)
        vm.onSigningKeySelected(signer.publicKey.fingerprint)
        vm.onActionClick()
        coVerify(exactly = 0) { encryptAndSignPgp.invoke(any()) }
        vm.onSigningKeySelected(replacement.publicKey.fingerprint)
        assertEquals(replacement, vm.selectedSigningKey.value)
    }

    @Test
    fun `a different certificate with the remembered id is not selected`() = runTest {
        val opened = keyPair(false)
        val original = keyPair(true, 7L)
        val suffix = "0000000000000007"
        fun certificate(prefix: String): PgpKeyPair {
            val fingerprint = prefix.repeat(24) + suffix
            return original.copy(
                publicKey = original.publicKey.copy(fingerprint = fingerprint),
                secretKey = original.secretKey!!.copy(fingerprint = fingerprint),
            )
        }
        val remembered = certificate("A")
        val replacement = certificate("B")
        val other = keyPair(true, 8L)
        stubKeys(opened, replacement, other, preferredFingerprint = remembered.publicKey.fingerprint)

        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)

        assertTrue(vm.signingKeys.value == listOf(replacement, other))
        assertTrue(vm.selectedSigningKey.value == null, "a reused key id must not choose a signer")
    }

    @Test
    fun `the remembered signing key wins over the opened key`() = runTest {
        val opened = keyPair(withSecretKey = true)
        val remembered = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(opened, remembered, preferredFingerprint = remembered.publicKey.fingerprint)

        val vm = newVm()

        assertEquals(remembered, vm.selectedSigningKey.value)
    }

    @Test
    fun `a missing remembered signing key falls back to the opened key`() = runTest {
        val opened = keyPair(withSecretKey = true)
        stubKeys(opened, keyPair(withSecretKey = true, keyId = 7L), preferredFingerprint = keyPair(true, 99L).publicKey.fingerprint, openedLast = true)

        val vm = newVm()

        assertEquals(opened, vm.selectedSigningKey.value)
    }

    @Test
    fun `a public only remembered signing key falls back to the opened key`() = runTest {
        val opened = keyPair(withSecretKey = true)
        stubKeys(
            opened, keyPair(withSecretKey = false, keyId = 7L), keyPair(withSecretKey = true, keyId = 8L),
            preferredFingerprint = keyPair(false, 7L).publicKey.fingerprint,
            openedLast = true,
        )

        val vm = newVm()

        assertEquals(opened, vm.selectedSigningKey.value)
    }

    @Test
    fun `the opened key is selected when it can sign and no key is remembered`() = runTest {
        val opened = keyPair(withSecretKey = true)
        stubKeys(opened, keyPair(withSecretKey = true, keyId = 7L), openedLast = true)

        val vm = newVm()

        assertEquals(opened, vm.selectedSigningKey.value)
    }

    @Test
    fun `a failed preferred signer read still selects the opened key`() = runTest {
        val opened = keyPair(withSecretKey = true)
        stubKeys(opened, keyPair(withSecretKey = true, keyId = 7L), openedLast = true)
        coEvery { getPreferredSigningKey.invoke(Unit) } throws IllegalStateException("Preference unavailable")

        val vm = newVm()
        runCurrent()

        assertEquals(opened, vm.selectedSigningKey.value)
    }

    @Test
    fun `a failed key list collection preserves all actions for an opened secret key`() = runTest {
        val opened = keyPair(withSecretKey = true)
        stubKeys(opened)
        coEvery { getAllPgpKeys.invoke(Unit) } returns flow { throw IllegalStateException("Key list unavailable") }

        val vm = newVm()
        runCurrent()

        assertEquals(opened, vm.pgpKey.value)
        assertEquals(CryptAction.entries.toList(), vm.availableActions.value)
    }

    @Test
    fun `a failed key list collection preserves encrypt and verify for a public only key`() = runTest {
        val opened = keyPair(withSecretKey = false)
        stubKeys(opened)
        coEvery { getAllPgpKeys.invoke(Unit) } returns flow { throw IllegalStateException("Key list unavailable") }

        val vm = newVm(CryptAction.ENCRYPT)
        runCurrent()

        assertEquals(opened, vm.pgpKey.value)
        assertEquals(listOf(CryptAction.ENCRYPT, CryptAction.VERIFY), vm.availableActions.value)
    }

    @Test
    fun `the only signing candidate is selected for a public only opened key`() = runTest {
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(keyPair(withSecretKey = false), signer)

        val vm = newVm(CryptAction.ENCRYPT)

        assertEquals(signer, vm.selectedSigningKey.value)
    }

    @Test
    fun `several signing candidates leave the choice unset for a public only opened key`() = runTest {
        stubKeys(
            keyPair(withSecretKey = false), keyPair(withSecretKey = true, keyId = 7L),
            keyPair(withSecretKey = true, keyId = 8L),
        )

        val vm = newVm(CryptAction.ENCRYPT)

        assertNull(vm.selectedSigningKey.value)
    }

    @Test
    fun `a signing key list arriving after the opened key still selects the signer`() = runTest {
        val opened = keyPair(withSecretKey = false)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(opened, preferredFingerprint = signer.publicKey.fingerprint)
        val keys = MutableStateFlow<List<PgpKeyPair>>(emptyList())
        coEvery { getAllPgpKeys.invoke(Unit) } returns keys.take(2)
        val vm = newVm(CryptAction.ENCRYPT)
        assertEquals(opened, vm.pgpKey.value)
        assertNull(vm.selectedSigningKey.value)

        keys.value = listOf(opened, signer, keyPair(withSecretKey = true, keyId = 8L))
        runCurrent()

        assertEquals(signer, vm.selectedSigningKey.value)
    }

    @Test
    fun `removing the selected signer requires a fresh choice and clears the previous result`() = runTest {
        val opened = keyPair(withSecretKey = true)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        val other = keyPair(withSecretKey = true, keyId = 8L)
        stubKeys(opened, preferredFingerprint = signer.publicKey.fingerprint)
        val keys = MutableStateFlow(listOf(other, signer, opened))
        coEvery { getAllPgpKeys.invoke(Unit) } returns keys.take(2)
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        val initialSigner = vm.selectedSigningKey.value
        vm.onPasswordChanged("sender-password")
        vm.outputText.value = "previous result"

        keys.value = listOf(other, opened)
        runCurrent()

        assertNull(vm.selectedSigningKey.value)
        assertEquals(signer, initialSigner)
        assertEquals("", vm.keyPassword.value)
        assertEquals("", vm.outputText.value)
    }

    @Test
    fun `automatic selection clears a passphrase entered before a signer was selected`() = runTest {
        val opened = keyPair(withSecretKey = false)
        val first = keyPair(withSecretKey = true, keyId = 7L)
        val remaining = keyPair(withSecretKey = true, keyId = 8L)
        stubKeys(opened)
        val keys = MutableStateFlow(listOf(opened, first, remaining))
        coEvery { getAllPgpKeys.invoke(Unit) } returns keys.take(2)
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        assertNull(vm.selectedSigningKey.value)
        vm.onPasswordChanged("unassigned-password")
        assertEquals("unassigned-password", vm.keyPassword.value)

        keys.value = listOf(opened, remaining)
        runCurrent()

        assertEquals(CryptAction.ENCRYPT_AND_SIGN, vm.action.value)
        assertEquals(remaining, vm.selectedSigningKey.value)
        assertEquals("", vm.keyPassword.value)
    }

    @Test
    fun `losing the remembered signer preserves the passphrase and active decrypt`() = runTest {
        val opened = keyPair(withSecretKey = true)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        val other = keyPair(withSecretKey = true, keyId = 8L)
        stubKeys(opened, preferredFingerprint = signer.publicKey.fingerprint)
        val keys = MutableStateFlow(listOf(other, signer, opened))
        coEvery { getAllPgpKeys.invoke(Unit) } returns keys.take(2)
        val gate = CompletableDeferred<Unit>()
        var finished = false
        coEvery { decryptPgp.invoke(any()) } coAnswers {
            try {
                gate.await()
                Outcome.Success(PgpDecryption("plaintext", PgpSignatureStatus.Unsigned))
            } finally {
                finished = true
            }
        }
        val vm = newVm(CryptAction.DECRYPT)
        assertEquals(signer, vm.selectedSigningKey.value)
        vm.onInputTextChanged("ciphertext")
        vm.onPasswordChanged("recipient-password")
        vm.onActionClick()
        val started = vm.isLoading.value

        keys.value = listOf(other, opened)
        runCurrent()
        val finishedBeforeRelease = finished
        val passwordDuringRun = vm.keyPassword.value
        gate.complete(Unit)
        runCurrent()

        assertTrue(started)
        assertEquals(CryptAction.DECRYPT, vm.action.value)
        assertEquals(opened, vm.selectedSigningKey.value)
        assertEquals("recipient-password", passwordDuringRun)
        assertFalse(finishedBeforeRelease)
        assertTrue(finished)
        assertEquals("plaintext", vm.outputText.value)
    }

    @Test
    fun `a new list refreshes the selected signing key path for the same fingerprint`() = runTest {
        val opened = keyPair(withSecretKey = true)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(opened, preferredFingerprint = signer.publicKey.fingerprint)
        val keys = MutableStateFlow(listOf(opened, signer))
        coEvery { getAllPgpKeys.invoke(Unit) } returns keys.take(2)
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        val initialSigner = vm.selectedSigningKey.value
        vm.onPasswordChanged("sender-password")
        vm.outputText.value = "previous result"
        val refreshed = signer.copy(secretKey = requireNotNull(signer.secretKey).copy(path = "/keys/moved-secret.asc"))

        keys.value = listOf(opened, refreshed)
        runCurrent()

        assertEquals(refreshed, vm.selectedSigningKey.value)
        assertEquals(signer, initialSigner)
        assertEquals("sender-password", vm.keyPassword.value)
        assertEquals("previous result", vm.outputText.value)
    }

    @Test
    fun `encrypt and sign without a selected signer does nothing`() = runTest {
        stubKeys(
            keyPair(withSecretKey = false), keyPair(withSecretKey = true, keyId = 7L),
            keyPair(withSecretKey = true, keyId = 8L),
        )
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)

        vm.onActionClick()
        runCurrent()

        coVerify(exactly = 0) { encryptAndSignPgp.invoke(any()) }
        coVerify(exactly = 0) { encryptPgp.invoke(any()) }
        assertFalse(vm.isLoading.value)
        assertFalse(vm.isError.value)
        assertNull(vm.errorMessage.value)
    }

    @Test
    fun `two signing identities in a shared file produce distinct requests`() = runTest {
        val opened = keyPair(false)
        fun signer(id: Long): PgpKeyPair {
            val pair = keyPair(true, id)
            return pair.copy(secretKey = pair.secretKey!!.copy(path = "/shared.asc"))
        }
        val first = signer(7L)
        val second = signer(8L)
        stubKeys(opened, first, second)
        val requests = mutableListOf<EncryptAndSignPgp.EncryptAndSignPgpData>()
        coEvery { encryptAndSignPgp.invoke(capture(requests)) } returns Outcome.Success("ciphertext")
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        vm.onInputTextChanged("same message")
        for (signer in listOf(first, second)) {
            vm.onSigningKeySelected(signer.publicKey.fingerprint)
            vm.onPasswordChanged("same password")
            vm.onActionClick()
        }

        assertEquals(2, requests.distinct().size)
    }

    @Test
    fun `encrypt and sign text uses the opened public path and the selected signer credentials`() = runTest {
        val opened = keyPair(withSecretKey = true)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(opened, signer, preferredFingerprint = signer.publicKey.fingerprint)
        coEvery { encryptAndSignPgp.invoke(any()) } returns Outcome.Success("ciphertext")
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        vm.onInputTextChanged("message")
        vm.onPasswordChanged("sender-password")

        vm.onActionClick()

        val request = EncryptAndSignPgp.EncryptAndSignPgpText(
            "message",
            recipient = PgpKeyRef(opened.publicKey.path, opened.publicKey.fingerprint),
            signer = PgpKeyRef(requireNotNull(signer.secretKey).path, signer.publicKey.fingerprint),
            password = "sender-password",
            armor = true,
        )
        coVerify(exactly = 1) { encryptAndSignPgp.invoke(request) }
    }

    @Test
    fun `encrypt and sign a file uses the opened public path and the selected signer credentials`() = runTest {
        val opened = keyPair(withSecretKey = true)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(opened, signer, preferredFingerprint = signer.publicKey.fingerprint)
        coEvery { encryptAndSignPgp.invoke(any()) } returns Outcome.Success("/encrypted.asc")
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        vm.onTargetToggle(true)
        vm.onFileSelectedChanged("/input.txt")
        vm.onPasswordChanged("sender-password")

        vm.onActionClick()

        val request = EncryptAndSignPgp.EncryptAndSignPgpFile(
            "/input.txt",
            recipient = PgpKeyRef(opened.publicKey.path, opened.publicKey.fingerprint),
            signer = PgpKeyRef(requireNotNull(signer.secretKey).path, signer.publicKey.fingerprint),
            password = "sender-password",
            armor = true,
        )
        coVerify(exactly = 1) { encryptAndSignPgp.invoke(request) }
    }

    @Test
    fun `successful encrypt and sign remembers the signer after publishing the output`() = runTest {
        val opened = keyPair(withSecretKey = true)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        val remembered = keyPair(withSecretKey = true, keyId = 8L)
        stubKeys(opened, remembered, signer, preferredFingerprint = remembered.publicKey.fingerprint)
        coEvery { encryptAndSignPgp.invoke(any()) } returns Outcome.Success("ciphertext")
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        var outputWhenRemembered: String? = null
        coEvery { rememberSigningKey.invoke(any()) } coAnswers {
            outputWhenRemembered = vm.outputText.value
        }

        assertEquals(remembered, vm.selectedSigningKey.value)
        vm.onSigningKeySelected(signer.publicKey.fingerprint)
        assertEquals(signer, vm.selectedSigningKey.value)
        coVerify(exactly = 0) { rememberSigningKey.invoke(any()) }
        vm.onActionClick()

        assertEquals("ciphertext", vm.outputText.value)
        coVerify(exactly = 1) { rememberSigningKey.invoke(any()) }
        coVerify(exactly = 1) { rememberSigningKey.invoke(signer.publicKey.fingerprint) }
        assertEquals("ciphertext", outputWhenRemembered)
    }

    @Test
    fun `an unreadable recipient secret is reported for text and files with or without signing`() = runTest {
        val message = "Could not read alice.asc. It may hold the secret key of this recipient, so nothing was encrypted."
        val refusal = Outcome.Error(message, PgpFailure.EncryptFailure)
        stubKeys(keyPair(withSecretKey = false), keyPair(withSecretKey = true, keyId = 7L))
        coEvery { encryptPgp.invoke(any()) } returns refusal
        coEvery { encryptAndSignPgp.invoke(any()) } returns refusal
        for (action in listOf(CryptAction.ENCRYPT, CryptAction.ENCRYPT_AND_SIGN)) {
            for (file in listOf(false, true)) {
                val vm = newVm(action)
                if (file) {
                    vm.onTargetToggle(true)
                    vm.onFileSelectedChanged("/input.txt")
                } else {
                    vm.onInputTextChanged("message")
                }
                if (action == CryptAction.ENCRYPT_AND_SIGN) vm.onPasswordChanged("sender-password")
                vm.onActionClick()

                assertTrue(vm.isError.value)
                assertEquals(message, vm.errorMessage.value)
                assertEquals("", vm.outputText.value)
                assertNull(vm.outputFilePath.value)
                assertNull(vm.pendingShare.value)
            }
        }
        coVerify(exactly = 0) { rememberSigningKey.invoke(any()) }
    }

    @Test
    fun `failed encrypt and sign never remembers a signer`() = runTest {
        val opened = keyPair(withSecretKey = true)
        stubKeys(opened, keyPair(withSecretKey = true, keyId = 7L), openedLast = true)
        coEvery { encryptAndSignPgp.invoke(any()) } returns Outcome.Error("Unlock failed.", PgpFailure.WrongPassword)
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        assertEquals(opened, vm.selectedSigningKey.value)

        vm.onActionClick()

        assertEquals("Unlock failed.", vm.errorMessage.value)
        coVerify(exactly = 0) { rememberSigningKey.invoke(any()) }
    }

    @Test
    fun `a superseded encrypt and sign publishes no output and remembers no signer`() = runTest {
        val opened = keyPair(withSecretKey = true)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(opened, signer, preferredFingerprint = signer.publicKey.fingerprint)
        val gate = CompletableDeferred<Unit>()
        var completed = false
        coEvery { encryptAndSignPgp.invoke(any()) } coAnswers {
            // Model an operation that can return success even after the view model cancels it.
            withContext(NonCancellable) { gate.await() }
            completed = true
            Outcome.Success("stale output")
        }
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        vm.onInputTextChanged("first")
        vm.onActionClick()
        val selectedDuringRun = vm.selectedSigningKey.value
        val wasLoading = vm.isLoading.value

        vm.onInputTextChanged("second")
        gate.complete(Unit)
        runCurrent()

        assertTrue(wasLoading)
        assertTrue(completed)
        assertEquals("second", vm.inputText.value)
        assertEquals("", vm.outputText.value)
        coVerify(exactly = 0) { rememberSigningKey.invoke(any()) }
        assertEquals(signer, selectedDuringRun)
    }

    @Test
    fun `choosing another signer clears the passphrase result and error and cancels the active run`() = runTest {
        val opened = keyPair(withSecretKey = true)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(opened, signer, openedLast = true)
        val gate = CompletableDeferred<Unit>()
        var finished = false
        coEvery { encryptAndSignPgp.invoke(any()) } coAnswers {
            try {
                gate.await()
                Outcome.Success("stale output")
            } finally {
                finished = true
            }
        }
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        assertEquals(opened, vm.selectedSigningKey.value)
        vm.onPasswordChanged("old-password")
        vm.onActionClick()
        val wasLoading = vm.isLoading.value
        vm.outputText.value = "old result"
        vm.outputFilePath.value = "/old.asc"
        vm.isError.value = true
        vm.errorMessage.value = "old error"

        vm.onSigningKeySelected(signer.publicKey.fingerprint)
        runCurrent()
        val cancelledBeforeRelease = finished
        gate.complete(Unit)
        runCurrent()

        assertTrue(wasLoading)
        assertTrue(cancelledBeforeRelease)
        assertEquals(signer, vm.selectedSigningKey.value)
        assertEquals("", vm.keyPassword.value)
        assertEquals("", vm.outputText.value)
        assertNull(vm.outputFilePath.value)
        assertFalse(vm.isError.value)
        assertNull(vm.errorMessage.value)
    }

    @Test
    fun `choosing the current signer or an unknown fingerprint preserves the crypt state`() = runTest {
        val opened = keyPair(withSecretKey = true)
        val other = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(opened, other, openedLast = true)
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        assertEquals(listOf(other, opened), vm.signingKeys.value)
        assertEquals(opened, vm.selectedSigningKey.value)
        vm.onPasswordChanged("sender-password")
        vm.outputText.value = "previous result"
        vm.outputFilePath.value = "/previous.asc"
        vm.isError.value = true
        vm.errorMessage.value = "previous error"

        for (fingerprint in listOf(opened.publicKey.fingerprint, "unknown")) {
            vm.onSigningKeySelected(fingerprint)
            runCurrent()

            assertEquals(opened, vm.selectedSigningKey.value)
            assertEquals("sender-password", vm.keyPassword.value)
            assertEquals("previous result", vm.outputText.value)
            assertEquals("/previous.asc", vm.outputFilePath.value)
            assertTrue(vm.isError.value)
            assertEquals("previous error", vm.errorMessage.value)
        }
    }

    @Test
    fun `switching into and out of encrypt and sign clears a different signer passphrase`() = runTest {
        val opened = keyPair(withSecretKey = true)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(opened, signer, preferredFingerprint = signer.publicKey.fingerprint)
        val vm = newVm()
        vm.onPasswordChanged("opened-key-password")

        vm.onActionSelected(CryptAction.ENCRYPT_AND_SIGN)

        assertEquals("", vm.keyPassword.value)
        vm.onPasswordChanged("sender-password")
        vm.onActionSelected(CryptAction.DECRYPT)
        assertEquals("", vm.keyPassword.value)
    }

    @Test
    fun `switching into and out of encrypt and sign keeps the opened signer passphrase`() = runTest {
        val opened = keyPair(withSecretKey = true)
        stubKeys(opened, keyPair(withSecretKey = true, keyId = 7L), openedLast = true)
        val vm = newVm()
        assertEquals(opened, vm.selectedSigningKey.value)
        vm.onPasswordChanged("opened-key-password")

        vm.onActionSelected(CryptAction.ENCRYPT_AND_SIGN)

        assertEquals("opened-key-password", vm.keyPassword.value)
        vm.onActionSelected(CryptAction.DECRYPT)
        assertEquals("opened-key-password", vm.keyPassword.value)
    }

    @Test
    fun `losing the last signer cannot downgrade a file to unsigned encryption`() = runTest {
        val opened = keyPair(withSecretKey = false)
        val signer = keyPair(withSecretKey = true, keyId = 7L)
        stubKeys(opened)
        val keys = MutableStateFlow(listOf(opened, signer))
        coEvery { getAllPgpKeys.invoke(Unit) } returns keys.take(2)
        val vm = newVm(CryptAction.ENCRYPT)
        vm.onActionSelected(CryptAction.ENCRYPT_AND_SIGN)
        assertEquals(CryptAction.ENCRYPT_AND_SIGN, vm.action.value)

        vm.onTargetToggle(true)
        vm.onFileSelectedChanged("/document")
        vm.onPasswordChanged("old")
        vm.outputFilePath.value = "/old.asc"
        vm.onSaveOutputClick()
        keys.value = listOf(opened)
        runCurrent()

        assertEquals(CryptAction.ENCRYPT_AND_SIGN, vm.action.value)
        assertEquals("", vm.keyPassword.value)
        assertNull(vm.pendingShare.value)
        vm.onActionClick()
        coVerify(exactly = 0) { encryptAndSignPgp.invoke(any()) }
        coVerify(exactly = 0) { encryptPgp.invoke(any()) }
        vm.onActionSelected(CryptAction.ENCRYPT)
        assertEquals(CryptAction.ENCRYPT, vm.action.value)
        assertEquals(listOf(CryptAction.ENCRYPT, CryptAction.VERIFY), vm.availableActions.value)
        assertNull(vm.selectedSigningKey.value)
    }

    @Test
    fun `an ambiguous remembered key ID must not select the first certificate`() = runTest {
        val opened = keyPair(false)
        val first = keyPair(true, 7L)
        val second = first.copy(
            publicKey = first.publicKey.copy(fingerprint = "OTHER"),
            secretKey = first.secretKey!!.copy(fingerprint = "OTHER"),
        )
        stubKeys(opened, first, second, preferredFingerprint = first.publicKey.fingerprint)

        val vm = newVm(CryptAction.ENCRYPT)

        assertNull(vm.selectedSigningKey.value)
        assertTrue(vm.signingKeys.value.isEmpty())
    }

    @Test
    fun `a recipient without a user ID can still be opened`() = runTest {
        val key = keyPair(false)
        stubKeys(key.copy(publicKey = key.publicKey.copy(userIds = emptyList())), keyPair(true, 7L))

        val vm = newVm(CryptAction.ENCRYPT)

        assertEquals("", vm.currentUserId.value)
        assertEquals(1, vm.signingKeys.value.size)
    }

    @Test
    fun `selecting an action clears input along with the previous crypt result and error`() = runTest {
        val vm = newVm()
        vm.inputText.value = "old ciphertext"
        vm.outputText.value = "old result"
        vm.isError.value = true
        vm.errorMessage.value = "old error"

        vm.onActionSelected(CryptAction.ENCRYPT)

        assertEquals(CryptAction.ENCRYPT, vm.action.value)
        assertEquals("", vm.inputText.value)
        assertEquals("", vm.outputText.value)
        assertEquals(false, vm.isError.value)
        assertEquals(null, vm.errorMessage.value)
    }

    @Test
    fun `changing between text and file clears input along with the previous crypt result and error`() = runTest {
        val vm = newVm()
        vm.inputText.value = "old ciphertext"
        vm.outputText.value = "old result"
        vm.isError.value = true
        vm.errorMessage.value = "old error"

        vm.onTargetToggle(true)

        assertEquals(true, vm.isFileTarget.value)
        assertEquals("", vm.inputText.value)
        assertEquals("", vm.outputText.value)
        assertEquals(false, vm.isError.value)
        assertEquals(null, vm.errorMessage.value)
    }

    private fun TestScope.completeDecrypt(vm: PgpCryptViewModel, file: Boolean = false) {
        val result = if (file) "/output/document" else "result"
        val notice = PgpSignatureStatus.Unchecked(listOf(7L))
        coEvery { decryptPgp.invoke(any()) } returns Outcome.Success(PgpDecryption(result, notice))
        if (file) {
            vm.onTargetToggle(true)
            vm.onFileSelectedChanged("/input/document.pgp")
        } else {
            vm.onInputTextChanged("ciphertext")
        }
        vm.onPasswordChanged("initial")
        vm.onActionClick()
        runCurrent()

        assertFalse(vm.isLoading.value)
        assertTrue(vm.keyPassword.value.isNotEmpty())
        assertTrue(vm.outputText.value == result)
        assertEquals(notice, vm.signatureStatus.value)
        if (file) {
            assertEquals(result, vm.outputFilePath.value)
            vm.onSaveOutputClick()
            assertEquals(result, vm.pendingShare.value?.filePath)
        }
    }

    private fun assertOutputCleared(vm: PgpCryptViewModel) {
        assertNull(vm.outputFilePath.value)
        assertNull(vm.pendingShare.value)
        assertTrue(vm.outputText.value.isEmpty(), "the completed output is still visible")
        assertNull(vm.signatureStatus.value)
    }

    @Test
    fun `editing the passphrase after text decrypt clears the result and signature notice`() = runTest {
        stubKeys(keyPair(true))
        val vm = newVm()
        completeDecrypt(vm)

        vm.onPasswordChanged("edited")
        runCurrent()

        assertTrue(vm.keyPassword.value == "edited")
        assertOutputCleared(vm)
    }

    @Test
    fun `editing the passphrase after file decrypt clears the file and pending save`() = runTest {
        stubKeys(keyPair(true))
        val vm = newVm()
        completeDecrypt(vm, file = true)

        vm.onPasswordChanged("edited")
        runCurrent()

        assertTrue(vm.keyPassword.value == "edited")
        assertOutputCleared(vm)
    }

    @Test
    fun `editing the input clears a completed result`() = runTest {
        stubKeys(keyPair(true))
        val vm = newVm()
        completeDecrypt(vm)

        vm.onInputTextChanged("changed")
        runCurrent()

        assertOutputCleared(vm)
    }

    @Test
    fun `changing the action clears a completed result`() = runTest {
        stubKeys(keyPair(true))
        val vm = newVm()
        completeDecrypt(vm)

        vm.onActionSelected(CryptAction.ENCRYPT)
        runCurrent()

        assertOutputCleared(vm)
    }

    @Test
    fun `manually changing the signer clears a completed result`() = runTest {
        val opened = keyPair(true)
        val other = keyPair(true, 7L)
        stubKeys(opened, other)
        coEvery { encryptAndSignPgp.invoke(any()) } returns Outcome.Success("ciphertext")
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        assertTrue(vm.selectedSigningKey.value == opened)
        vm.onInputTextChanged("input")
        vm.onPasswordChanged("initial")
        vm.onActionClick()
        runCurrent()
        assertFalse(vm.isLoading.value)
        assertTrue(vm.outputText.value.isNotEmpty())

        vm.onSigningKeySelected(other.publicKey.fingerprint)
        runCurrent()

        assertTrue(vm.selectedSigningKey.value == other)
        assertOutputCleared(vm)
    }

    // The initial lookup opens the screen. From the first emission onward a fresh lookup
    // sees the same account contents as the list, including deletions and replacements.
    private fun changingKeys(opened: PgpKeyPair, emissions: Int): MutableSharedFlow<List<PgpKeyPair>> {
        var lookup: PgpKeyPair? = opened
        val keys = MutableSharedFlow<List<PgpKeyPair>>(replay = 1)
        coEvery { getPgpKey.invoke(OPENED_KEY_ID) } coAnswers { lookup }
        coEvery { getAllPgpKeys.invoke(Unit) } returns keys.take(emissions).onEach { list ->
            lookup = list.singleOrNull { it.publicKey.keyId == OPENED_KEY_ID }
        }
        return keys
    }

    private fun assertUnavailable(vm: PgpCryptViewModel) {
        assertTrue(vm.pgpKey.value == null, "the opened certificate is still available")
        assertTrue(vm.availableActions.value.isEmpty())
        assertOutputCleared(vm)
        assertTrue(vm.keyPassword.value.isEmpty())
        assertTrue(vm.currentUserId.value.isEmpty())
        assertTrue(vm.isError.value)
        assertEquals("This key is unavailable. Open the key list to choose another.", vm.errorMessage.value)
    }

    @Test
    fun `the opened key leaves the list and lookup while another signer remains`() = runTest {
        val opened = keyPair(true)
        val other = keyPair(true, 7L)
        val keys = changingKeys(opened, emissions = 2)
        val vm = newVm()
        keys.emit(listOf(opened, other))
        runCurrent()
        assertTrue(vm.pgpKey.value == opened)
        assertTrue(vm.currentUserId.value.isNotEmpty())
        completeDecrypt(vm, file = true)

        keys.emit(listOf(other))
        runCurrent()

        assertUnavailable(vm)
    }

    @Test
    fun `the first list replaces the opened key with another fingerprint at the same id`() = runTest {
        val opened = keyPair(true)
        val replacement = opened.copy(
            publicKey = opened.publicKey.copy(fingerprint = "DCBA42"),
            secretKey = opened.secretKey!!.copy(fingerprint = "DCBA42"),
        )
        val keys = changingKeys(opened, emissions = 1)
        val vm = newVm()
        completeDecrypt(vm)

        keys.emit(listOf(replacement))
        runCurrent()

        assertUnavailable(vm)
    }

    @Test
    fun `the opened key is gone before the first list arrives`() = runTest {
        val keys = changingKeys(keyPair(true), emissions = 1)
        val vm = newVm()
        completeDecrypt(vm)

        keys.emit(emptyList())
        runCurrent()

        assertUnavailable(vm)
    }

    @Test
    fun `the opened key recovers when listed again after being unavailable`() = runTest {
        val opened = keyPair(true)
        val keys = changingKeys(opened, emissions = 3)
        val vm = newVm()
        keys.emit(listOf(opened))
        runCurrent()
        completeDecrypt(vm)
        keys.emit(emptyList())
        runCurrent()
        assertUnavailable(vm)

        keys.emit(listOf(opened))
        runCurrent()

        assertTrue(vm.pgpKey.value == opened)
        assertEquals(CryptAction.entries.toList(), vm.availableActions.value)
        assertEquals(opened.publicKey.userIds.first().wireForm(), vm.currentUserId.value)
        assertFalse(vm.isError.value)
        assertNull(vm.errorMessage.value)
        assertTrue(vm.keyPassword.value.isEmpty())
        assertOutputCleared(vm)
    }

    @Test
    fun `refreshing the same fingerprint updates the opened key actions and user id but keeps the result`() = runTest {
        val opened = keyPair(true)
        val updatedId = UserId(name = "Alice", email = "alice@example.com", isRevoked = false)
        val refreshed = PgpKeyPair(
            publicKey = opened.publicKey.copy(path = "/keys/moved.asc", userIds = listOf(updatedId)),
            secretKey = null,
        )
        val keys = changingKeys(opened, emissions = 2)
        val vm = newVm()
        keys.emit(listOf(opened))
        runCurrent()
        assertTrue(CryptAction.DECRYPT in vm.availableActions.value)
        assertEquals(opened.publicKey.userIds.first().wireForm(), vm.currentUserId.value)
        completeDecrypt(vm)
        val result = vm.outputText.value
        val notice = vm.signatureStatus.value

        keys.emit(listOf(refreshed))
        runCurrent()

        assertTrue(vm.pgpKey.value == refreshed, "the opened key did not refresh")
        assertEquals(listOf(CryptAction.ENCRYPT, CryptAction.VERIFY), vm.availableActions.value)
        assertEquals(updatedId.wireForm(), vm.currentUserId.value)
        assertTrue(vm.outputText.value == result)
        assertEquals(notice, vm.signatureStatus.value)
    }

    @Test
    fun `losing the opened secret key clears the decrypt passphrase but keeps the result`() = runTest {
        val opened = keyPair(true)
        val publicOnly = opened.copy(secretKey = null, canSign = false)
        val keys = changingKeys(opened, emissions = 2)
        val vm = newVm()
        keys.emit(listOf(opened))
        runCurrent()
        completeDecrypt(vm)
        val result = vm.outputText.value
        val notice = vm.signatureStatus.value

        keys.emit(listOf(publicOnly))
        runCurrent()

        assertTrue(vm.pgpKey.value == publicOnly)
        assertTrue(vm.keyPassword.value.isEmpty(), "the decrypt passphrase outlived the secret key")
        assertTrue(vm.outputText.value == result)
        assertEquals(notice, vm.signatureStatus.value)
    }

    @Test
    fun `losing the opened secret key keeps a different signer's passphrase`() = runTest {
        val opened = keyPair(true)
        val signer = keyPair(true, 7L)
        val publicOnly = opened.copy(secretKey = null, canSign = false)
        val keys = changingKeys(opened, emissions = 2)
        coEvery { getPreferredSigningKey.invoke(Unit) } returns signer.publicKey.fingerprint
        coEvery { encryptAndSignPgp.invoke(any()) } returns Outcome.Success("ciphertext")
        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        keys.emit(listOf(opened, signer))
        runCurrent()
        assertTrue(vm.selectedSigningKey.value == signer)
        vm.onInputTextChanged("input")
        vm.onPasswordChanged("signer-password")
        vm.onActionClick()
        runCurrent()
        assertFalse(vm.isLoading.value)
        assertTrue(vm.keyPassword.value == "signer-password")
        assertTrue(vm.outputText.value.isNotEmpty())

        keys.emit(listOf(publicOnly, signer))
        runCurrent()

        assertTrue(vm.pgpKey.value == publicOnly)
        assertEquals(CryptAction.ENCRYPT_AND_SIGN, vm.action.value)
        assertTrue(vm.selectedSigningKey.value == signer)
        assertTrue(vm.keyPassword.value == "signer-password")
    }

    @Test
    fun `a confirmed opened key missing from the first list yields to the remembered signer`() = runTest {
        val opened = keyPair(true)
        val remembered = keyPair(true, 7L)
        coEvery { getPgpKey.invoke(OPENED_KEY_ID) } returns opened
        coEvery { getPreferredSigningKey.invoke(Unit) } returns remembered.publicKey.fingerprint
        coEvery { getAllPgpKeys.invoke(Unit) } returns flowOf(listOf(remembered))

        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        runCurrent()

        assertTrue(vm.selectedSigningKey.value == remembered, "the remembered signer should be selected")
        assertTrue(opened in vm.signingKeys.value)
        assertTrue(remembered in vm.signingKeys.value)
        assertTrue(CryptAction.ENCRYPT_AND_SIGN in vm.availableActions.value)
    }

    @Test
    fun `an empty first list keeps the confirmed opened key selected for encrypt and sign`() = runTest {
        val opened = keyPair(true)
        coEvery { getPgpKey.invoke(OPENED_KEY_ID) } returns opened
        coEvery { getAllPgpKeys.invoke(Unit) } returns flowOf(emptyList())

        val vm = newVm(CryptAction.ENCRYPT_AND_SIGN)
        runCurrent()

        assertTrue(CryptAction.ENCRYPT_AND_SIGN in vm.availableActions.value)
        assertTrue(vm.selectedSigningKey.value == opened)
        assertTrue(opened in vm.signingKeys.value)
    }

    @Test
    fun `a failed confirming lookup keeps the result and allows later key refreshes`() = runTest {
        val opened = keyPair(true)
        val refreshed = opened.copy(publicKey = opened.publicKey.copy(path = "/keys/moved.asc"))
        val keys = MutableStateFlow(listOf(opened))
        var lookupFailed = false
        coEvery { getPgpKey.invoke(OPENED_KEY_ID) } coAnswers {
            if (keys.value.isEmpty()) {
                lookupFailed = true
                error("Key lookup unavailable")
            }
            keys.value.single()
        }
        coEvery { getAllPgpKeys.invoke(Unit) } returns keys.take(3)
        val vm = newVm()
        completeDecrypt(vm)
        val result = vm.outputText.value
        val notice = vm.signatureStatus.value
        val actions = vm.availableActions.value

        keys.value = emptyList()
        runCurrent()

        assertTrue(lookupFailed)
        assertTrue(vm.pgpKey.value == opened)
        assertEquals(actions, vm.availableActions.value)
        assertTrue(vm.outputText.value == result)
        assertEquals(notice, vm.signatureStatus.value)
        assertTrue(vm.keyPassword.value.isNotEmpty())
        assertFalse(vm.isError.value)
        assertNull(vm.errorMessage.value)

        keys.value = listOf(refreshed)
        runCurrent()

        assertTrue(vm.pgpKey.value == refreshed, "the next key list was not processed")
        assertTrue(vm.outputText.value == result)
    }

    @Test
    fun `a key absent from the list still works when the lookup returns it`() = runTest {
        val opened = keyPair(true)
        coEvery { getPgpKey.invoke(OPENED_KEY_ID) } returns opened
        coEvery { getAllPgpKeys.invoke(Unit) } returns flowOf(emptyList())

        val vm = newVm()
        runCurrent()

        assertTrue(vm.pgpKey.value == opened)
        assertTrue(CryptAction.DECRYPT in vm.availableActions.value)
        assertEquals(opened.publicKey.userIds.first().wireForm(), vm.currentUserId.value)
        assertFalse(vm.isError.value)
        assertNull(vm.errorMessage.value)
        completeDecrypt(vm)
    }

    @Test
    fun `plain decrypt exposes unchecked claims separately from the output`() = runTest {
        coEvery { getPgpKey.invoke(any()) } returns keyPair(withSecretKey = true)
        val unchecked = PgpSignatureStatus.Unchecked(listOf(7L))
        coEvery { decryptPgp.invoke(any()) } returns Outcome.Success(PgpDecryption("result", unchecked))
        val vm = newVm()

        vm.onActionClick()

        assertEquals("result", vm.outputText.value)
        assertEquals(unchecked, vm.signatureStatus.value)
    }

    @Test
    fun `verified output carries the verified signer`() = runTest {
        coEvery { getPgpKey.invoke(any()) } returns keyPair(withSecretKey = true)
        coEvery { decryptAndVerifyPgp.invoke(any()) } returns Outcome.Success(PgpDecryption("result", verified))
        val vm = newVm(CryptAction.DECRYPT_AND_VERIFY)

        vm.onActionClick()

        assertEquals("result", vm.outputText.value)
        assertEquals(verified, vm.signatureStatus.value)
    }

    @Test
    fun `clear-sign verification checks the opened certificate by fingerprint and shows the signed text and signer`() = runTest {
        val opened = keyPair(withSecretKey = false)
        stubKeys(opened)
        val text = "first line\n- second line"
        coEvery { verifyClearSignature.invoke(any()) } returns Outcome.Success(PgpVerifiedText(text, verified))
        val vm = newVm(CryptAction.VERIFY)
        vm.onInputTextChanged("pasted signed block")

        vm.onActionClick()

        val chosen = PgpKeyRef(opened.publicKey.path, opened.publicKey.fingerprint)
        coVerify { verifyClearSignature.invoke(VerifyClearSignature.VerifyClearSignPgpText("pasted signed block", chosen)) }
        assertEquals(text, vm.outputText.value)
        assertEquals(verified, vm.signatureStatus.value)
    }

    @Test
    fun `verifying a clear-signed file shows the signed text and signer without an output file`() = runTest {
        val opened = keyPair(withSecretKey = false)
        stubKeys(opened)
        val text = "signed file contents"
        coEvery { verifyClearSignature.invoke(any()) } returns Outcome.Success(PgpVerifiedText(text, verified))
        val vm = newVm(CryptAction.VERIFY)
        vm.onTargetToggle(true)
        vm.onFileSelectedChanged("/message.asc")

        vm.onActionClick()

        val chosen = PgpKeyRef(opened.publicKey.path, opened.publicKey.fingerprint)
        coVerify { verifyClearSignature.invoke(VerifyClearSignature.VerifyClearSignPgpFile("/message.asc", chosen)) }
        assertEquals(text, vm.outputText.value)
        assertEquals(verified, vm.signatureStatus.value)
        assertNull(vm.outputFilePath.value)
    }

    @Test
    fun `a failed clear-sign verification clears an earlier valid result and shows the reason`() = runTest {
        stubKeys(keyPair(withSecretKey = false))
        coEvery { verifyClearSignature.invoke(any()) } returns Outcome.Success(PgpVerifiedText("earlier result", verified))
        val vm = newVm(CryptAction.VERIFY)
        vm.onActionClick()
        assertEquals("earlier result", vm.outputText.value)
        assertEquals(verified, vm.signatureStatus.value)

        val message = "This message was not signed by the selected key."
        coEvery { verifyClearSignature.invoke(any()) } returns Outcome.Error(message, PgpFailure.SignerKeyNotFound(7L))
        vm.onActionClick()

        assertEquals(true, vm.isError.value)
        assertEquals(message, vm.errorMessage.value)
        assertEquals("", vm.outputText.value)
        assertEquals(null, vm.signatureStatus.value)
    }

    @Test
    fun `unsigned output clears a previous signature status`() = runTest {
        coEvery { getPgpKey.invoke(any()) } returns keyPair(withSecretKey = true)
        coEvery { decryptPgp.invoke(any()) } returns Outcome.Success(PgpDecryption("result", PgpSignatureStatus.Unsigned))
        val vm = newVm()
        vm.signatureStatus.value = PgpSignatureStatus.Unchecked(listOf(7L))

        vm.onActionClick()

        assertEquals("result", vm.outputText.value)
        assertEquals(null, vm.signatureStatus.value)
    }

    @Test
    fun `failed verification clears the previous result and shows the specific error`() = runTest {
        coEvery { getPgpKey.invoke(any()) } returns keyPair(withSecretKey = true)
        coEvery { decryptAndVerifyPgp.invoke(any()) } returns Outcome.Success(PgpDecryption("/out", verified))
        val vm = newVm(CryptAction.DECRYPT_AND_VERIFY)
        vm.onTargetToggle(true)
        vm.onFileSelectedChanged("/message.asc")
        vm.onActionClick()
        assertEquals("/out", vm.outputText.value)
        vm.onSaveOutputClick()

        val message = "The signature does not match this message."
        coEvery { decryptAndVerifyPgp.invoke(any()) } returns Outcome.Error(message, PgpFailure.SignatureMismatch)
        vm.onActionClick()

        assertEquals(true, vm.isError.value)
        assertEquals(message, vm.errorMessage.value)
        assertEquals("", vm.outputText.value)
        assertEquals(null, vm.signatureStatus.value)
        assertEquals(null, vm.outputFilePath.value)
        assertEquals(null, vm.pendingShare.value)
    }

    @Test
    fun `editing input during verification discards the stale result`() = runTest {
        coEvery { getPgpKey.invoke(any()) } returns keyPair(withSecretKey = true)
        val gate = CompletableDeferred<Unit>()
        coEvery { decryptAndVerifyPgp.invoke(any()) } coAnswers {
            gate.await()
            Outcome.Success(PgpDecryption("stale", verified))
        }
        val vm = newVm(CryptAction.DECRYPT_AND_VERIFY)
        vm.onInputTextChanged("first")
        vm.onActionClick()
        assertEquals(true, vm.isLoading.value)

        vm.onInputTextChanged("second")
        gate.complete(Unit)
        runCurrent()

        assertEquals("second", vm.inputText.value)
        assertEquals("", vm.outputText.value)
        assertEquals(null, vm.signatureStatus.value)
    }

    @Test
    fun `editing the passphrase cancels verification and discards its result`() = runTest {
        coEvery { getPgpKey.invoke(any()) } returns keyPair(withSecretKey = true)
        val gate = CompletableDeferred<Unit>()
        var finished = false
        coEvery { decryptAndVerifyPgp.invoke(any()) } coAnswers {
            try {
                gate.await()
                Outcome.Success(PgpDecryption("stale", verified))
            } finally {
                finished = true
            }
        }
        val vm = newVm(CryptAction.DECRYPT_AND_VERIFY)
        vm.onActionClick()
        assertEquals(true, vm.isLoading.value)

        vm.onPasswordChanged("replacement")
        runCurrent()
        val cancelledBeforeRelease = finished
        gate.complete(Unit)
        runCurrent()

        assertEquals("", vm.outputText.value)
        assertEquals(null, vm.signatureStatus.value)
        assertEquals(false, vm.isLoading.value)
        assertEquals(true, cancelledBeforeRelease)
    }

    @Test
    fun `a second click leaves only one active verification`() = runTest {
        coEvery { getPgpKey.invoke(any()) } returns keyPair(withSecretKey = true)
        val gates = listOf(CompletableDeferred<Unit>(), CompletableDeferred<Unit>())
        var calls = 0
        val active = mutableSetOf<Int>()
        coEvery { decryptAndVerifyPgp.invoke(any()) } coAnswers {
            val index = calls++
            active.add(index)
            try {
                gates[index].await()
                Outcome.Success(PgpDecryption("result $index", verified))
            } finally {
                active.remove(index)
            }
        }
        val vm = newVm(CryptAction.DECRYPT_AND_VERIFY)
        vm.onActionClick()
        assertEquals(setOf(0), active.toSet())
        vm.onActionClick()
        runCurrent()
        val running = active.toSet()
        val loading = vm.isLoading.value
        // Finish newest first so a late first completion cannot overwrite its output.
        gates.asReversed().forEach { it.complete(Unit) }
        runCurrent()

        assertEquals(1, running.size)
        assertEquals(true, loading)
        assertEquals("result ${running.single()}", vm.outputText.value)
        assertEquals(false, vm.isLoading.value)
    }

    @Test
    fun `loading follows the active job through input invalidation`() = runTest {
        coEvery { getPgpKey.invoke(any()) } returns keyPair(withSecretKey = true)
        val gate = CompletableDeferred<Unit>()
        var active = false
        coEvery { decryptPgp.invoke(any()) } coAnswers {
            active = true
            try {
                gate.await()
                Outcome.Success(PgpDecryption("stale", PgpSignatureStatus.Unsigned))
            } finally {
                active = false
            }
        }
        val vm = newVm()
        vm.onActionClick()
        assertEquals(true, vm.isLoading.value)
        vm.onInputTextChanged("changed")
        runCurrent()
        val stillRunning = active
        val loading = vm.isLoading.value
        gate.complete(Unit)
        runCurrent()

        assertEquals(stillRunning, loading)
        assertEquals(false, stillRunning)
        assertEquals(false, vm.isLoading.value)
    }

    @Test
    fun `a failed decrypt shows its message and falls back to an action sentence when blank`() = runTest {
        coEvery { getPgpKey.invoke(any()) } returns keyPair(withSecretKey = true)
        coEvery { decryptPgp.invoke(any()) } returns Outcome.Error("wrong passphrase", PgpFailure.WrongPassword)
        val vm = newVm()

        vm.onActionClick()

        assertEquals(true, vm.isError.value)
        assertEquals("wrong passphrase", vm.errorMessage.value)
        assertEquals("", vm.outputText.value)

        coEvery { decryptPgp.invoke(any()) } returns Outcome.Error("", PgpFailure.WrongPassword)

        vm.onActionClick()

        assertEquals("Decryption failed.", vm.errorMessage.value)
    }

    @Test
    fun `editing input or password clears the crypt error message`() = runTest {
        coEvery { getPgpKey.invoke(any()) } returns keyPair(withSecretKey = true)
        coEvery { decryptPgp.invoke(any()) } returns Outcome.Error("wrong passphrase", PgpFailure.WrongPassword)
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
    fun `a picked saved password replaces whatever was typed in the key password field`() = runTest {
        val vm = newVm()
        vm.onPasswordChanged("typed-by-hand")

        SecretPickerResult.Selected("pgp-vault-secret").applyTo(vm::onPasswordChanged)

        assertEquals("pgp-vault-secret", vm.keyPassword.value)
    }

    /**
     * The negative that matters. A user who opens the picker, sees nothing useful and backs out
     * still has whatever they had typed — a cancel that blanked the field, or that quietly wrote
     * some other entry's password into it, would be the worst possible failure mode for a decrypt
     * form.
     */
    @Test
    fun `cancelling the picker leaves the typed key password exactly as it was`() = runTest {
        val vm = newVm()
        vm.onPasswordChanged("typed-by-hand")

        SecretPickerResult.Cancelled.applyTo(vm::onPasswordChanged)

        assertEquals("typed-by-hand", vm.keyPassword.value)
    }

    /** Cancelling after a fill must not undo the fill either. */
    @Test
    fun `cancelling a second picker session leaves the filled key password in place`() = runTest {
        val vm = newVm(action = CryptAction.SIGN)
        SecretPickerResult.Selected("first-choice").applyTo(vm::onPasswordChanged)

        SecretPickerResult.Cancelled.applyTo(vm::onPasswordChanged)

        assertEquals("first-choice", vm.keyPassword.value)
    }

    /**
     * The picker's own result flow does not replay, so nothing is left holding the secret there.
     * The field is the copy that *does* persist for as long as the screen does, so the screen going
     * away has to take it with it.
     */
    @Test
    fun `onCleared drops the key password the picker filled in`() = runTest {
        val vm = newVm()
        SecretPickerResult.Selected("pgp-vault-secret").applyTo(vm::onPasswordChanged)
        assertEquals("pgp-vault-secret", vm.keyPassword.value)

        ViewModelStore().apply { put("pgp-crypt", vm) }.clear()

        assertEquals("", vm.keyPassword.value)
    }

    @Test
    fun `onCleared drops a hand-typed key password too`() = runTest {
        val vm = newVm(action = CryptAction.DECRYPT_AND_VERIFY)
        vm.onPasswordChanged("typed-by-hand")

        ViewModelStore().apply { put("pgp-crypt", vm) }.clear()

        assertEquals("", vm.keyPassword.value)
    }

    /**
     * Filling from the vault must not become a second way to put a secret on the clipboard. The
     * picker takes no clipboard dependency at all (pinned in `SecretPickerViewModelTest`); this
     * pins the other end, that routing a selection into the field copies nothing.
     */
    @Test
    fun `filling the field from the vault never touches the clipboard`() = runTest {
        val vm = newVm()

        SecretPickerResult.Selected("pgp-vault-secret").applyTo(vm::onPasswordChanged)

        coVerify(exactly = 0) { copyToClipboard.invoke(any()) }
    }

    /**
     * The layer rule, pinned structurally: this view model is assembled from domain use cases and
     * plain values only. It fails if anyone injects a data-layer type, and — the reason it exists
     * here — if anyone hands the crypt view model the picker itself. The picker is screen state,
     * and a view model that owned one would own a live vault feed and a delivered password.
     */
    @Test
    fun `the crypt view model is built from domain use cases only`() {
        // Synthetics are the compiler's default-argument bridges, not the declared surface.
        val parameterTypes = PgpCryptViewModel::class.java.declaredConstructors
            .filterNot { it.isSynthetic }
            .single()
            .parameterTypes

        val foreign = parameterTypes.filterNot {
            it.isPrimitive || it == String::class.java || it.name.startsWith("ai.passman.domain.")
        }

        assertEquals(emptyList(), foreign.map { it.name })
    }

    private companion object {
        const val OPENED_KEY_ID = 42L
    }
}
