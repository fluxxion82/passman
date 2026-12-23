package ai.passman.screens.ui.keystore.create

import ai.passman.design.keystore.AddKeystoreKeyContent
import ai.passman.screens.ui.password.CredentialPromptDialog
import ai.passman.viewmodel.keystore.create.AddKeystoreKeyViewModel
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.ErrorCreation
import ai.passman.viewvo.navigation.SuccessCreation
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.*
import androidx.navigation.NavController
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch

@Composable
fun AddKeystoreKeyScreen(navController: NavController, snackbarHostState: SnackbarHostState, presenter: AddKeystoreKeyViewModel) {
    LaunchedEffect(presenter, snackbarHostState) {
        presenter.navigation.receiveAsFlow().collect { navEvent ->
            when (navEvent) {
                Back -> navController.navigateUp()
                is ErrorCreation -> launch {
                    snackbarHostState.showSnackbar(presenter.snackbarMessage(navEvent))
                }
                SuccessCreation -> navController.navigateUp()
            }
        }
    }

    val keyStoreType by presenter.keyStoreType.collectAsState()
    val keyStoreName by presenter.keyStoreName.collectAsState()
    val keyAlias by presenter.keyAlias.collectAsState()
    val keyPassword by presenter.keyPassword.collectAsState()
    val keyAlgorithm by presenter.keyAlgorithm.collectAsState()
    val keystorePassword by presenter.keystorePassword.collectAsState()
    val isSavePassToListChecked by presenter.isSavePassToListChecked.collectAsState()
    val isLoading by presenter.isLoading.collectAsState()

    CredentialPromptDialog(
        prompt = presenter.credentialPrompt,
        copyFailed = presenter.copyFailed,
        onConfirm = presenter::confirmCredentialPrompt,
        onCopy = presenter::copyCredential,
        onCancel = presenter::cancelCredentialPrompt,
    )

    AddKeystoreKeyContent(
        keyStoreType = keyStoreType,
        keyStoreName = keyStoreName,
        keyAlias = keyAlias,
        keyAlgorithm = keyAlgorithm,
        keyPassword = keyPassword,
        isSavePassToListChecked = isSavePassToListChecked,
        isLoading = isLoading,
        keyStorePassword = keystorePassword,
        onKeyAlgorithmPicked = presenter::onKeyAlgorithmPicked,
        onKeyPasswordChanged = presenter::onKeyPasswordChanged,
        onKeyAliasChanged = presenter::onKeyAliasChanged,
        onKeyStorePasswordChange = presenter::onKeystorePasswordChanged,
        onReGenPass = presenter::onReGenPass,
        onSavePasswordChecked = presenter::onSavePasswordClicked,
        onAddClicked = presenter::onAddKeyClick,
    )
}
