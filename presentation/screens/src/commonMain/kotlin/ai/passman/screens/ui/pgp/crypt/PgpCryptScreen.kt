package ai.passman.screens.ui.pgp.crypt

import ai.passman.design.crypt.CryptoToolContent
import ai.passman.design.dialog.ConfirmShareDialog
import ai.passman.design.crypt.model.ToolSet
import ai.passman.design.pgp.longToHex
import ai.passman.screens.ui.password.rememberSavedPasswordPicker
import ai.passman.domain.crypto.model.CryptAction
import ai.passman.domain.pgp.model.PgpSignatureStatus
import ai.passman.viewmodel.pgp.crypt.PgpCryptViewModel
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalFocusManager
import androidx.navigation.NavController
import kotlinx.coroutines.launch

@Composable
fun PgpToolsScreen(navController: NavController, snackbarHostState: SnackbarHostState, presenter: PgpCryptViewModel) {
    val scope = rememberCoroutineScope()
    val focusManager = LocalFocusManager.current

    val selectedFilePath by presenter.selectedFilePath.collectAsState()
    val keyPassword by presenter.keyPassword.collectAsState()
    val userId by presenter.currentUserId.collectAsState()
    val inputData by presenter.inputText.collectAsState()
    val outputData by presenter.outputText.collectAsState()
    val signatureStatus by presenter.signatureStatus.collectAsState()
    val pgpKey by presenter.pgpKey.collectAsState()
    val signingKeys by presenter.signingKeys.collectAsState()
    val selectedSigningKey by presenter.selectedSigningKey.collectAsState()
    val signingKeyLabels = remember(signingKeys) {
        signingKeys.map { pair ->
            val key = pair.publicKey
            val name = key.userIds.firstOrNull()?.wireForm() ?: key.fileName
            "$name • ${longToHex(key.keyId)}"
        }
    }
    val action by presenter.action.collectAsState()
    val availableActions by presenter.availableActions.collectAsState()
    val isFileTarget by presenter.isFileTarget.collectAsState()
    val isLoading by presenter.isLoading.collectAsState()
    val isError by presenter.isError.collectAsState()
    val errorMessage by presenter.errorMessage.collectAsState()
    val outputFilePath by presenter.outputFilePath.collectAsState()
    val pendingShare by presenter.pendingShare.collectAsState()

    // A picked password arrives through the same setter the keyboard uses, so the view model never
    // learns where it came from and nothing records that this key was opened with that entry.
    val openSavedPasswordPicker = rememberSavedPasswordPicker {
        presenter.onPasswordChanged(it)
        focusManager.clearFocus()
    }

    pendingShare?.let { request ->
        ConfirmShareDialog(
            fileName = request.fileName,
            kind = request.kind,
            onConfirm = presenter::onShareConfirmed,
            onDismiss = presenter::onShareDismissed,
        )
    }

    val selectedFingerprint = selectedSigningKey?.publicKey?.fingerprint
    val signerIndex = signingKeys.indexOfFirst { it.publicKey.fingerprint == selectedFingerprint }
    CryptoToolContent(
        toolSet = ToolSet.PGP,
        action = action,
        availableActions = availableActions,
        signingKeyLabels = signingKeyLabels,
        selectedSigningKeyIndex = signerIndex,
        selectedSignerFingerprint = selectedFingerprint,
        onSigningKeySelected = { index ->
            signingKeys.getOrNull(index)?.let { presenter.onSigningKeySelected(it.publicKey.fingerprint) }
        },
        actionEnabled = action in availableActions && (action != CryptAction.ENCRYPT_AND_SIGN || signerIndex >= 0),
        isFileTarget = isFileTarget,
        keyName = pgpKey?.publicKey?.keyId?.let { longToHex(it).takeLast(8) }.orEmpty(),
        keyAlias = pgpKey?.publicKey?.fileName.orEmpty(),
        keyFingerprint = pgpKey?.publicKey?.fingerprint.orEmpty(),
        userIds = pgpKey?.publicKey?.userIds?.map { it.wireForm() }.orEmpty(),
        password = keyPassword,
        selectedUserId = userId,
        filePath = selectedFilePath,
        inputData = inputData,
        inputSignatureData = "",
        outputData = outputData,
        outputNotice = signatureStatus?.notice(),
        isLoading = isLoading,
        isError = isError,
        errorMessage = errorMessage,
        useSalt = false,
        saltIv = "",
        regenSalt = {},
        onSaltIvChanged = {},
        onSaltIvChecked = {},
        onActionSelected = presenter::onActionSelected,
        onTargetToggle = presenter::onTargetToggle,
        onUserIdSelected = presenter::onUserIdSelected,
        onFilePathSelected = presenter::onFileSelectedChanged,
        onTextChanged = presenter::onInputTextChanged,
        onInputSignatureChanged = {},
        onPasswordChanged = presenter::onPasswordChanged,
        onUseSavedPassword = openSavedPasswordPicker,
        onExecuteAction = presenter::onActionClick,
        onCopyClicked = {
            scope.launch {
                snackbarHostState.showSnackbar("Output Copied!")
            }
            presenter.onCopyClicked(it)
        },
        onSaveOutput = outputFilePath?.let { { presenter.onSaveOutputClick() } },
    )
}

private fun PgpSignatureStatus.notice(): String? = when (this) {
    PgpSignatureStatus.Unsigned -> null
    is PgpSignatureStatus.Unchecked -> buildString {
        append("Signature present, not verified.")
        if (claimedSignerKeyIds.isNotEmpty()) {
            append(" Claimed signer key ID: ")
            append(claimedSignerKeyIds.joinToString(", ", transform = ::longToHex))
            append('.')
        }
    }
    is PgpSignatureStatus.Verified -> buildString {
        append("Signature verified. Key fingerprint: $primaryFingerprint.")
        append(" Signing key ID: ${longToHex(signingKeyId)}.")
        userId?.let { append(" Name on key (not verified): $it.") }
    }
}
