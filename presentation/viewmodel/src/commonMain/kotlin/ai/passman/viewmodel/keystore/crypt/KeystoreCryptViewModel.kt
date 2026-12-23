package ai.passman.viewmodel.keystore.crypt

import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.keystore.*
import ai.passman.domain.keystore.exception.KeystoreFailure
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.keystore.model.KeystoreLookup
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.settings.ShareFile
import ai.passman.domain.settings.model.ShareFileKind
import ai.passman.domain.settings.model.ShareFileRequest
import ai.passman.domain.user.lock.EndLostSession
import ai.passman.logging.KLogger
import ai.passman.viewmodel.base.BaseViewModel
import androidx.lifecycle.viewModelScope
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.Random
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.launch

@OptIn(ExperimentalEncodingApi::class)
open class KeystoreCryptViewModel(
    val keystorePath: String,
    val keystoreName: String,
    val keyAlias: String,
    initialAction: CryptAction,
    initialFileTarget: Boolean,
    private val getKeystoreKey: GetKeystoreKey,
    private val getKeystore: GetKeystore,
    private val endLostSession: EndLostSession,
    private val encrypt: Encrypt,
    private val decrypt: Decrypt,
    private val sign: SignWithKey,
    private val verifySignatureKeystore: VerifySignatureKeystore,
    private val encryptAndSignFile: EncryptAndSignFile,
    private val decryptAndVerifyFile: DecryptAndVerifyFile,
    private val copyToClipboard: CopyToClipboard,
    private val shareFile: ShareFile,
) : BaseViewModel() {
    val action = MutableStateFlow(initialAction)
    val isFileTarget = MutableStateFlow(initialFileTarget)
    val availableActions = MutableStateFlow(emptyList<CryptAction>())
    val keystoreKeyAlgorithm = MutableStateFlow(KeystoreKeyAlgorithm.UNKNOWN)
    val aliasPassword = MutableStateFlow("")
    val selectedFilePath = MutableStateFlow("")

    val inputText = MutableStateFlow("")
    val inputSignatureData = MutableStateFlow("")
    val outputData = MutableStateFlow("")

    val outputFilePath = MutableStateFlow<String?>(null)
    val pendingShare = MutableStateFlow<ShareFileRequest?>(null)

    val useSalt = MutableStateFlow(false)
    val saltIv = MutableStateFlow("")
    val useRecoverySalt = MutableStateFlow(false)
    val recoverySalt = MutableStateFlow("")
    val isLoading = MutableStateFlow(false)
    val isError = MutableStateFlow(false)
    val errorMessage = MutableStateFlow<String?>(null)
    private var keyReadError: String? = null

    init {
        viewModelScope.launch {
            val keyResult = catchingCancellable {
                getKeystoreKey(
                    GetKeystoreKey.KeystoreKeyRequest(
                        keystorePath = keystorePath,
                        keystoreName = keystoreName,
                        keyAlias = keyAlias,
                    ),
                )
            }
            val key = keyResult.getOrNull()
            if (key == null) {
                if (keyResult.isSuccess && sessionMissing()) {
                    handleLostSession()
                    return@launch
                }
                val message = "Could not read this key. Go back to the keystore list and open this keystore again."
                keyReadError = message
                reportError(message)
                return@launch
            }
            keystoreKeyAlgorithm.value = key.keyAlgorithm
            availableActions.value = CryptAction.entries.filter { it in key.supportedActions }
        }
    }

    // An edit followed by an undo must still invalidate the earlier operation.
    private var generation = 0L
    private var activeJob: Job? = null

    private class CryptRun(
        val id: Long,
        val operation: CryptAction,
        val fileTarget: Boolean,
        val input: String,
        val signature: String,
        val password: String,
        val salt: String,
    )

    fun onFileSelectedChanged(file: String) {
        invalidateOutput()
        selectedFilePath.value = file
    }

    fun onPasswordChanged(password: String) {
        invalidateOutput()
        aliasPassword.value = password
    }

    fun onInputTextChanged(inputText: String) {
        invalidateOutput()
        this.inputText.value = inputText
    }

    fun onActionSelected(selectedAction: CryptAction) {
        invalidateOutput()
        inputText.value = ""
        inputSignatureData.value = ""
        action.value = selectedAction
    }

    fun onTargetToggle(file: Boolean) {
        invalidateOutput()
        inputText.value = ""
        inputSignatureData.value = ""
        isFileTarget.value = file
    }

    fun onInputSignatureChanged(inputSignature: String) {
        invalidateOutput()
        inputSignatureData.value = inputSignature
    }

    fun regenSalt() {
        invalidateOutput()
        saltIv.value = Base64.encode(Random.nextBytes(KEY_LENGTH))
    }

    fun onSaltIvChecked(checked: Boolean) {
        invalidateOutput()
        useSalt.value = checked
    }

    fun onSaltIvChanged(salt: String) {
        invalidateOutput()
        saltIv.value = salt
    }

    fun onRecoverySaltChecked(checked: Boolean) {
        invalidateOutput()
        useRecoverySalt.value = checked
    }

    fun onRecoverySaltChanged(salt: String) {
        invalidateOutput()
        recoverySalt.value = salt
    }

    fun onActionClick() {
        val selected = action.value
        if (selected !in availableActions.value || activeJob != null) return

        invalidateOutput()
        val fileTarget = isFileTarget.value
        val decrypting = selected == CryptAction.DECRYPT || selected == CryptAction.DECRYPT_AND_VERIFY
        val run = CryptRun(
            id = generation,
            operation = selected,
            fileTarget = fileTarget,
            input = if (fileTarget) selectedFilePath.value else inputText.value,
            signature = inputSignatureData.value,
            password = aliasPassword.value,
            salt = when {
                useSalt.value -> saltIv.value
                decrypting && useRecoverySalt.value -> recoverySalt.value
                else -> ""
            },
        )
        // Register the job before it can finish synchronously on the main dispatcher.
        val job = viewModelScope.launch(start = CoroutineStart.LAZY) {
            try {
                run.execute()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                if (run.id == generation) reportError(selected.failureMessage())
            } finally {
                if (activeJob === coroutineContext.job) {
                    activeJob = null
                    isLoading.value = false
                }
            }
        }
        activeJob = job
        isLoading.value = true
        job.start()
    }

    private fun CryptAction.failureMessage(): String = when (this) {
        CryptAction.ENCRYPT -> "Encryption failed."
        CryptAction.DECRYPT -> "Decryption failed."
        CryptAction.SIGN -> "Signing failed."
        CryptAction.VERIFY -> "Signature verification failed."
        CryptAction.ENCRYPT_AND_SIGN -> "Encryption and signing failed."
        CryptAction.DECRYPT_AND_VERIFY -> "Decryption and signature verification failed."
    }

    fun onCopyClicked(inputText: String) {
        viewModelScope.launch {
            copyToClipboard(inputText)
        }
    }

    /**
     * Drop the alias password when the screen goes away.
     *
     * The saved-password picker keeps nothing after a session — its result is a replay-free event —
     * so [aliasPassword] is the one copy of a vault secret that outlives the tap, and it lives
     * exactly as long as this view model does. Clearing it here bounds that to the screen, whether
     * the password arrived from the picker or from the keyboard.
     *
     * Assigned rather than emitted: the scope is already cancelled by the time this runs.
     */
    override fun onCleared() {
        invalidateOutput()
        aliasPassword.value = ""
        super.onCleared()
    }

    private suspend fun sessionMissing(): Boolean {
        val lookup = catchingCancellable {
            getKeystore(GetKeystore.GetKeystoreRequest(keystorePath, keystoreName)).first()
        }.getOrNull()
        return lookup is KeystoreLookup.Found && lookup.unlockFailure == KeystoreFailure.NoSession
    }

    private suspend fun handleLostSession() {
        aliasPassword.value = ""
        catchingCancellable { endLostSession(Unit) }
            .onFailure { KLogger.e(it) { "Failed to end the lost session" } }
    }

    private suspend fun <T : Any> CryptRun.result(outcome: Outcome<T>, step: CryptAction = operation): T? {
        if (id != generation) return null
        return when (outcome) {
            is Outcome.Success -> outcome.value
            is Outcome.Error -> {
                if (outcome.cause == KeystoreFailure.NoSession) {
                    handleLostSession()
                } else {
                    reportError(outcome.message.ifBlank { step.failureMessage() })
                }
                null
            }
        }
    }

    private fun CryptRun.showOutput(output: String, file: String? = null) {
        if (id != generation) return
        outputFilePath.value = file.takeIf { fileTarget }
        outputData.value = output
    }

    private suspend fun CryptRun.execute() {
        when (operation) {
            CryptAction.ENCRYPT -> encryptData()?.let { showOutput(it, it) }
            CryptAction.DECRYPT -> decryptData()?.let { showOutput(it, it) }
            CryptAction.SIGN -> signData(input)?.let { showOutput(it) }
            CryptAction.VERIFY -> verifyData()?.let { verified ->
                showOutput(if (verified) "Signature is valid." else "Signature is not valid.")
            }
            CryptAction.ENCRYPT_AND_SIGN -> encryptAndSign()
            CryptAction.DECRYPT_AND_VERIFY -> decryptAndVerify()
        }
    }

    private suspend fun CryptRun.encryptData(): String? {
        val request = if (fileTarget) {
            Encrypt.EncryptKeystoreData.EncryptFile(
                keystorePath, keystoreName, keyAlias, password, salt, filePath = input,
            )
        } else {
            Encrypt.EncryptKeystoreData.EncryptText(
                keystorePath, keystoreName, keyAlias, password, salt, plaintext = input,
            )
        }
        return result(encrypt(request), CryptAction.ENCRYPT)?.ciphertextOrPath
    }

    private suspend fun CryptRun.decryptData(): String? {
        val request = if (fileTarget) {
            Decrypt.DecryptKeystoreData.DecryptFile(
                keystorePath, keystoreName, keyAlias, password, salt, encryptedFilePath = input,
            )
        } else {
            Decrypt.DecryptKeystoreData.DecryptText(
                keystorePath, keystoreName, keyAlias, password, salt, cipherText = input,
            )
        }
        return result(decrypt(request), CryptAction.DECRYPT)
    }

    private suspend fun CryptRun.signData(data: String): String? {
        val request = if (fileTarget) {
            SignWithKey.SignFile(data, keystorePath, keystoreName, keyAlias, password)
        } else {
            SignWithKey.SignText(data, keystorePath, keystoreName, keyAlias, password)
        }
        return result(sign(request), CryptAction.SIGN)
    }

    private suspend fun CryptRun.verifyData(): Boolean? {
        val request = if (fileTarget) {
            VerifySignatureKeystore.VerifySignFile(input, keystorePath, keystoreName, signature, keyAlias)
        } else {
            VerifySignatureKeystore.VerifySignText(keystorePath, keystoreName, keyAlias, input, signature)
        }
        return result(verifySignatureKeystore(request), CryptAction.VERIFY)
    }

    private suspend fun CryptRun.encryptAndSign() {
        val encrypted: String
        val signed: String
        if (fileTarget) {
            val request = EncryptAndSignFile.Request(keystorePath, keystoreName, keyAlias, password, salt, input)
            val file = result(encryptAndSignFile(request)) ?: return
            encrypted = file.encryptedData.ciphertextOrPath
            signed = file.signature
        } else {
            encrypted = encryptData() ?: return
            signed = signData(encrypted) ?: return
        }
        showOutput(
            output =
                """
                    encrypted:
                    $encrypted

                    signed:
                    $signed
                """.trimIndent(),
            file = encrypted,
        )
    }

    private suspend fun CryptRun.decryptAndVerify() {
        val decrypted = if (fileTarget) {
            val request = DecryptAndVerifyFile.Request(
                keystorePath, keystoreName, keyAlias, password, salt, input, signature,
            )
            result(decryptAndVerifyFile(request)) ?: return
        } else {
            val plaintext = decryptData() ?: return
            // The signature covers the submitted ciphertext, even after decryption succeeds.
            val verified = verifyData() ?: return
            if (!verified) {
                reportError("Signature is not valid. The decrypted output was not kept.")
                return
            }
            plaintext
        }
        showOutput(
            output =
                """
                    decrypted:
                    $decrypted

                    verified:
                    true
                """.trimIndent(),
            file = decrypted,
        )
    }

    fun onSaveOutputClick() {
        val path = outputFilePath.value ?: return
        pendingShare.value = ShareFileRequest(
            filePath = path,
            displayName = path.substringAfterLast('/').substringAfterLast('\\'),
            kind = ShareFileKind.CryptOutput,
        )
    }

    fun onShareConfirmed() {
        val request = pendingShare.value ?: return
        pendingShare.value = null
        val id = generation
        viewModelScope.launch {
            val shared = catchingCancellable { shareFile(request) }.getOrDefault(false)
            if (!shared && id == generation) {
                reportError("Could not offer ${request.displayName} to save.")
            }
        }
    }

    fun onShareDismissed() {
        pendingShare.value = null
    }

    private fun invalidateOutput() {
        generation++
        activeJob?.cancel()
        activeJob = null
        isLoading.value = false
        outputData.value = ""
        outputFilePath.value = null
        pendingShare.value = null
        isError.value = keyReadError != null
        errorMessage.value = keyReadError
    }

    private fun reportError(message: String) {
        isError.value = true
        errorMessage.value = message
    }

    companion object {
        private const val KEY_LENGTH = 2048
    }
}
