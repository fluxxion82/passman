package ai.passman.viewmodel.pgp.crypt

import ai.passman.logging.KLogger
import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.invoke
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.pgp.*
import ai.passman.domain.pgp.model.PgpKeyPair
import ai.passman.domain.pgp.model.PgpKeyRef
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

    private var requiresSignerChoice = false

    init {
        KLogger.d {
            """
                key id: $keyId
                action: ${action.value}
                isFile: ${isFileTarget.value}
            """.trimIndent()
        }
        viewModelScope.launch {
            val key = getPgpKey(keyId)
            if (key == null) {
                reportError("", "This key is unavailable. Open the key list to choose another.")
                return@launch
            }
            pgpKey.emit(key)
            availableActions.value = actionsFor(key, hasSigners = false)
            currentUserId.emit(key.publicKey.userIds.firstOrNull()?.wireForm().orEmpty())
            val preferredId = catchingCancellable { getPreferredSigningKey() }.getOrNull()

            // The list may never emit. The opened key can sign in the meantime, but this
            // provisional selection must yield to the remembered signer on the first emission.
            val fallback = listOfNotNull(key.takeIf { it.canSign && it.secretKey != null })
            if (fallback.isNotEmpty()) updateSigningKeys(key, preferredId, fallback)
            var firstEmission = true
            catchingCancellable {
                getAllPgpKeys().collect { keys ->
                    // Preferences and display labels still use IDs. Never resolve a collision
                    // to whichever certificate happens to occur first in the list.
                    val counts = keys.groupingBy { it.publicKey.keyId }.eachCount()
                    val candidates = keys.filter {
                        it.canSign && it.secretKey != null && counts[it.publicKey.keyId] == 1
                    }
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
        CryptAction.entries.filter { action ->
            when (action) {
                CryptAction.ENCRYPT, CryptAction.VERIFY -> true
                CryptAction.DECRYPT, CryptAction.DECRYPT_AND_VERIFY -> opened.secretKey != null
                CryptAction.SIGN -> opened.secretKey != null && opened.canSign
                CryptAction.ENCRYPT_AND_SIGN -> hasSigners
            }
        }

    private fun updateSigningKeys(
        opened: PgpKeyPair,
        preferredId: Long?,
        candidates: List<PgpKeyPair>,
        keepSelection: Boolean = true,
    ) {
        signingKeys.value = candidates
        availableActions.value = actionsFor(opened, candidates.isNotEmpty())
        val signing = action.value == CryptAction.ENCRYPT_AND_SIGN
        val current = selectedSigningKey.value?.publicKey?.fingerprint
        val refreshed = candidates.singleOrNull { it.publicKey.fingerprint == current }
        if (signing && current != null && refreshed == null) {
            // Leave Also sign checked even if no candidates remain. The user must opt out
            // explicitly before a file prepared for signing can be sent unsigned.
            requiresSignerChoice = true
            changeSigner(null)
            return
        }
        if (requiresSignerChoice) return

        val next = refreshed?.takeIf { keepSelection }
            ?: candidates.singleOrNull { it.publicKey.keyId == preferredId }
            ?: candidates.singleOrNull { it.publicKey.fingerprint == opened.publicKey.fingerprint }
            ?: candidates.singleOrNull()
        if (signing && current != next?.publicKey?.fingerprint) {
            changeSigner(next)
        } else {
            selectedSigningKey.value = next
        }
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

    private fun PgpKeyPair.publicRef() = PgpKeyRef(publicKey.path, publicKey.fingerprint)
    private fun PgpKeyPair.secretRef() = PgpKeyRef(requireNotNull(secretKey).path, publicKey.fingerprint)

    private suspend fun CryptRun.doEncrypt() {
        val request = if (fileTarget) {
            EncryptPgp.EncryptPgpData.EncryptPgpFile(selectedFilePath.value, pgpKey.value!!.publicRef())
        } else {
            EncryptPgp.EncryptPgpData.EncryptPgpText(inputText.value, pgpKey.value!!.publicRef())
        }
        complete(encryptPgp(request), "Encryption failed.") { showOutput(it) }
    }

    private suspend fun CryptRun.doDecrypt() {
        val request = if (fileTarget) {
            DecryptPgp.DecryptPgpData.DecryptPgpFile(selectedFilePath.value, pgpKey.value!!.secretRef(), keyPassword.value)
        } else {
            DecryptPgp.DecryptPgpData.DecryptPgpText(inputText.value, pgpKey.value!!.secretRef(), keyPassword.value)
        }
        complete(decryptPgp(request), "Decryption failed.") { showOutput(it.output, it.signature) }
    }

    private suspend fun CryptRun.doClearSign() {
        val request = if (fileTarget) {
            ClearSignPgp.ClearSignPgpFile(selectedFilePath.value, pgpKey.value!!.secretRef(), keyPassword.value)
        } else {
            ClearSignPgp.ClearSignPgpText(inputText.value, pgpKey.value!!.secretRef(), keyPassword.value)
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
            DecryptAndVerify.DecryptAndVerifyFile(selectedFilePath.value, pgpKey.value!!.secretRef(), keyPassword.value)
        } else {
            DecryptAndVerify.DecryptAndVerifyText(inputText.value, pgpKey.value!!.secretRef(), keyPassword.value)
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
        val recipient = requireNotNull(pgpKey.value).publicRef()
        val signingKey = signer.secretRef()
        val request = if (fileTarget) {
            EncryptAndSignPgp.EncryptAndSignPgpFile(selectedFilePath.value, recipient, signingKey, keyPassword.value, true)
        } else {
            EncryptAndSignPgp.EncryptAndSignPgpText(inputText.value, recipient, signingKey, keyPassword.value, true)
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
        if (wasSigning != willSign && selectedSigningKey.value?.publicKey?.fingerprint != pgpKey.value?.publicKey?.fingerprint) {
            keyPassword.value = ""
        }
        invalidateOutput()
        inputText.value = ""
        action.value = selectedAction
    }

    fun onSigningKeySelected(fingerprint: String) {
        viewModelScope.launch {
            if (selectedSigningKey.value?.publicKey?.fingerprint == fingerprint) return@launch
            val signer = signingKeys.value.singleOrNull { it.publicKey.fingerprint == fingerprint } ?: return@launch
            requiresSignerChoice = false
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
            if (selectedAction !in availableActions.value) return@launch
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
