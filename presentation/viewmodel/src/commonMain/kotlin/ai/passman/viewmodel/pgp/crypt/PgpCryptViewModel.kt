package ai.passman.viewmodel.pgp.crypt

import ai.passman.logging.KLogger
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.invoke
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.pgp.*
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.domain.settings.ShareFile
import ai.passman.domain.settings.model.ShareFileKind
import ai.passman.domain.settings.model.ShareFileRequest
import ai.passman.viewmodel.base.BaseViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.job
import kotlinx.coroutines.launch

open class PgpCryptViewModel(
    private val keyId: Long,
    initialAction: CryptAction,
    initialFileTarget: Boolean,
    private val getPgpKey: GetPgpKey,
    private val getAllPgpKeys: GetAllPgpKeys,
    private val getPreferredSigningKey: GetPreferredSigningKey,
    private val rememberSigningKey: RememberSigningKey,
    private val encryptPgp: EncryptPgp,
    private val encryptAndSignPgp: EncryptAndSignPgp,
    private val decryptPgp: DecryptPgp,
    private val clearSign: ClearSignPgp,
    private val decryptAndVerifyPgp: DecryptAndVerify,
    private val verifyClearSignature: VerifyClearSignature,
    private val copyToClipboard: CopyToClipboard,
    private val shareFile: ShareFile,
) : BaseViewModel() {
    val action = MutableStateFlow(initialAction)
    val isFileTarget = MutableStateFlow(initialFileTarget)
    val availableActions = MutableStateFlow<List<CryptAction>>(emptyList())
    val selectedFilePath = MutableStateFlow("")
    val keyPassword = MutableStateFlow("")
    val currentUserId = MutableStateFlow("")

    val subKeys = MutableStateFlow(listOf<String>())
    val inputText = MutableStateFlow("")
    val outputText = MutableStateFlow("")

    val signatureStatus = MutableStateFlow<PgpSignatureStatus?>(null)
    val outputFilePath = MutableStateFlow<String?>(null)
    val pendingShare = MutableStateFlow<ShareFileRequest?>(null)

    val optionSelected = MutableStateFlow(-1)

    val pgpKey = MutableStateFlow<PgpKeyPair?>(null)
    val signingKeys = MutableStateFlow<List<PgpKeyPair>>(emptyList())
    val selectedSigningKey = MutableStateFlow<PgpKeyPair?>(null)
    val isLoading = MutableStateFlow(false)
    val isError = MutableStateFlow(false)
    val errorMessage = MutableStateFlow<String?>(null)

    init {
        KLogger.d {
            """
                key id: $keyId
                action: ${action.value}
                isFile: ${isFileTarget.value}
            """.trimIndent()
        }
        viewModelScope.launch {
            val key = getPgpKey(keyId) ?: return@launch
            pgpKey.emit(key)
            availableActions.value = actionsFor(key, hasSigners = false)
            currentUserId.emit(key.publicKey.userIds.first().wireForm())
            val preferredId = catchingCancellable { getPreferredSigningKey() }.getOrNull()

            // The list may never emit. The opened key can sign in the meantime, but this
            // provisional selection must yield to the remembered signer on the first emission.
            val fallback = listOfNotNull(key.takeIf { it.secretKey != null })
            if (fallback.isNotEmpty()) updateSigningKeys(key, preferredId, fallback)
            var firstEmission = true
            catchingCancellable {
                getAllPgpKeys().collect { keys ->
                    val candidates = keys.filter { it.secretKey != null }
                    updateSigningKeys(key, preferredId, candidates, keepSelection = !firstEmission)
                    firstEmission = false
                }
            }.onFailure {
                // Whatever was last published stays: the provisional signer, or the last good list.
                KLogger.w { "Failed to load signing keys" }
            }
        }
    }

    private fun actionsFor(opened: PgpKeyPair, hasSigners: Boolean): List<CryptAction> =
        when {
            opened.secretKey != null -> CryptAction.entries.toList()
            hasSigners -> listOf(CryptAction.ENCRYPT, CryptAction.VERIFY, CryptAction.ENCRYPT_AND_SIGN)
            else -> listOf(CryptAction.ENCRYPT, CryptAction.VERIFY)
        }

    private fun updateSigningKeys(
        opened: PgpKeyPair,
        preferredId: Long?,
        candidates: List<PgpKeyPair>,
        keepSelection: Boolean = true,
    ) {
        signingKeys.value = candidates
        availableActions.value = actionsFor(opened, candidates.isNotEmpty())
        if (action.value !in availableActions.value) selectAction(CryptAction.ENCRYPT)

        val currentId = selectedSigningKey.value?.publicKey?.keyId
        val next = candidates.firstOrNull { keepSelection && it.publicKey.keyId == currentId }
            ?: candidates.firstOrNull { it.publicKey.keyId == preferredId }
            ?: candidates.firstOrNull { it.publicKey.keyId == opened.publicKey.keyId }
            ?: candidates.singleOrNull()
        if (currentId != next?.publicKey?.keyId) {
            if (action.value == CryptAction.ENCRYPT_AND_SIGN) {
                changeSigner(next)
                return
            }
            if (currentId == null) keyPassword.value = ""
        }
        selectedSigningKey.value = next
    }

    // An edit can be undone before a slow operation finishes, so comparing the current input
    // with the original input would still allow a stale result through.
    private var generation = 0L
    private var activeJob: Job? = null
    private class CryptRun(val id: Long, val fileTarget: Boolean)

    private inline fun <T : Any> CryptRun.complete(outcome: Outcome<T>, fallback: String, onSuccess: (T) -> Unit) {
        if (id != generation) return
        when (outcome) {
            is Outcome.Error -> reportError(outcome.message, fallback)
            is Outcome.Success -> onSuccess(outcome.value)
        }
    }

    private fun CryptRun.showOutput(output: String, signature: PgpSignatureStatus? = null) {
        signatureStatus.value = signature.takeUnless { it == PgpSignatureStatus.Unsigned }
        outputFilePath.value = if (fileTarget) output else null
        outputText.value = output
    }

    private suspend fun CryptRun.doEncrypt() {
        val request = if (fileTarget) {
            EncryptPgp.EncryptPgpData.EncryptPgpFile(selectedFilePath.value, pgpKey.value!!.publicKey.path)
        } else {
            EncryptPgp.EncryptPgpData.EncryptPgpText(inputText.value, pgpKey.value!!.publicKey.path)
        }
        complete(encryptPgp(request), "Encryption failed.") { showOutput(it) }
    }

    private suspend fun CryptRun.doDecrypt() {
        val request = if (fileTarget) {
            DecryptPgp.DecryptPgpData.DecryptPgpFile(selectedFilePath.value, pgpKey.value!!.secretKey!!.path, keyPassword.value)
        } else {
            DecryptPgp.DecryptPgpData.DecryptPgpText(inputText.value, pgpKey.value!!.secretKey!!.path, keyPassword.value)
        }
        complete(decryptPgp(request), "Decryption failed.") { showOutput(it.output, it.signature) }
    }

    private suspend fun CryptRun.doClearSign() {
        val request = if (fileTarget) {
            ClearSignPgp.ClearSignPgpFile(selectedFilePath.value, pgpKey.value!!.secretKey!!.path, keyPassword.value)
        } else {
            ClearSignPgp.ClearSignPgpText(inputText.value, pgpKey.value!!.secretKey!!.path, keyPassword.value)
        }
        complete(clearSign(request), "Signing failed.") { showOutput(it) }
    }

    private suspend fun CryptRun.verifySign() {
        val request = if (fileTarget) {
            VerifyClearSignature.VerifyClearSignPgpFile(selectedFilePath.value, pgpKey.value!!.publicKey.path)
        } else {
            VerifyClearSignature.VerifyClearSignPgpText(inputText.value, pgpKey.value!!.publicKey.path)
        }
        complete(verifyClearSignature(request), "Signature verification failed.") { outputText.value = "Signature is valid." }
    }

    private suspend fun CryptRun.decryptAndVerify() {
        val request = if (fileTarget) {
            DecryptAndVerify.DecryptAndVerifyFile(selectedFilePath.value, pgpKey.value!!.secretKey!!.path, keyPassword.value)
        } else {
            DecryptAndVerify.DecryptAndVerifyText(inputText.value, pgpKey.value!!.secretKey!!.path, keyPassword.value)
        }
        val fallback = "Decryption and signature verification failed."
        complete(decryptAndVerifyPgp(request), fallback) { result ->
            if (result.signature is PgpSignatureStatus.Verified) {
                showOutput(result.output, result.signature)
            } else {
                reportError("", fallback)
            }
        }
    }

    private suspend fun CryptRun.encryptAndSign(signer: PgpKeyPair) {
        val publicPath = requireNotNull(pgpKey.value).publicKey.path
        val privatePath = requireNotNull(signer.secretKey).path
        val request = if (fileTarget) {
            EncryptAndSignPgp.EncryptAndSignPgpFile(selectedFilePath.value, publicPath, privatePath, keyPassword.value, true)
        } else {
            EncryptAndSignPgp.EncryptAndSignPgpText(inputText.value, publicPath, privatePath, keyPassword.value, true)
        }
        complete(encryptAndSignPgp(request), "Encryption and signing failed.") {
            showOutput(it)
            rememberSigningKey(signer.publicKey.keyId)
        }
    }

    fun onFileSelectedChanged(file: String) {
        viewModelScope.launch {
            invalidateOutput()
            selectedFilePath.value = file
        }
    }

    fun onUserIdSelected(userId: String) {
        viewModelScope.launch {
            currentUserId.emit(userId)
        }
    }

    fun onPasswordChanged(password: String) {
        viewModelScope.launch {
            if (activeJob != null) invalidateOutput()
            isError.value = false
            errorMessage.value = null
            keyPassword.value = password
        }
    }

    fun onInputTextChanged(inputText: String) {
        viewModelScope.launch {
            invalidateOutput()
            this@PgpCryptViewModel.inputText.value = inputText
        }
    }

    fun onActionSelected(selectedAction: CryptAction) {
        viewModelScope.launch { selectAction(selectedAction) }
    }

    private fun selectAction(selectedAction: CryptAction) {
        val wasSigning = action.value == CryptAction.ENCRYPT_AND_SIGN
        val willSign = selectedAction == CryptAction.ENCRYPT_AND_SIGN
        if (wasSigning != willSign && selectedSigningKey.value?.publicKey?.keyId != keyId) {
            keyPassword.value = ""
        }
        invalidateOutput()
        inputText.value = ""
        action.value = selectedAction
    }

    fun onSigningKeySelected(keyId: Long) {
        viewModelScope.launch {
            if (selectedSigningKey.value?.publicKey?.keyId == keyId) return@launch
            val signer = signingKeys.value.firstOrNull { it.publicKey.keyId == keyId } ?: return@launch
            changeSigner(signer)
        }
    }

    private fun changeSigner(signer: PgpKeyPair?) {
        invalidateOutput()
        keyPassword.value = ""
        selectedSigningKey.value = signer
    }

    fun onTargetToggle(file: Boolean) {
        viewModelScope.launch {
            invalidateOutput()
            inputText.value = ""
            isFileTarget.value = file
        }
    }

    fun onActionClick() {
        viewModelScope.launch {
            // Two taps can arrive before the screen disables the action.
            if (activeJob?.isActive == true) return@launch
            val selectedAction = action.value
            val signer = selectedSigningKey.value
            if (selectedAction == CryptAction.ENCRYPT_AND_SIGN && signer == null) return@launch
            invalidateOutput()
            val job = coroutineContext.job
            activeJob = job
            val run = CryptRun(generation, isFileTarget.value)
            isLoading.value = true
            try {
                when (selectedAction) {
                    CryptAction.ENCRYPT -> run.doEncrypt()
                    CryptAction.DECRYPT -> run.doDecrypt()
                    CryptAction.SIGN -> run.doClearSign()
                    CryptAction.VERIFY -> run.verifySign()
                    CryptAction.ENCRYPT_AND_SIGN -> run.encryptAndSign(requireNotNull(signer))
                    CryptAction.DECRYPT_AND_VERIFY -> run.decryptAndVerify()
                }
            } finally {
                // Cancellation can finish after a replacement run has already started.
                if (activeJob === job) {
                    activeJob = null
                    isLoading.value = false
                }
            }
        }
    }

    fun onCopyClicked(inputText: String) {
        viewModelScope.launch {
            copyToClipboard(inputText)
        }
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
            if (!shareFile(request) && id == generation) {
                reportError("", "Could not offer ${request.displayName} to save.")
            }
        }
    }

    fun onShareDismissed() {
        pendingShare.value = null
    }

    private fun invalidateOutput() {
        generation++
        activeJob?.cancel()
        outputText.value = ""
        signatureStatus.value = null
        outputFilePath.value = null
        pendingShare.value = null
        isError.value = false
        errorMessage.value = null
    }

    private fun reportError(message: String, fallback: String) {
        isError.value = true
        errorMessage.value = message.ifBlank { fallback }
    }

    /**
     * Drop the key password when the screen goes away.
     *
     * The saved-password picker keeps nothing after a session — its result is a replay-free event —
     * so [keyPassword] is the one copy of a vault secret that outlives the tap, and it lives exactly
     * as long as this view model does. Clearing it here bounds that to the screen, whether the
     * password arrived from the picker or from the keyboard.
     *
     * Assigned rather than emitted: the scope is already cancelled by the time this runs.
     */
    override fun onCleared() {
        keyPassword.value = ""
        super.onCleared()
    }
}
