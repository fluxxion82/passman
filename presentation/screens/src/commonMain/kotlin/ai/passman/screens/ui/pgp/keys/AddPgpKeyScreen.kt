package ai.passman.screens.ui.pgp.keys

import ai.passman.design.pgp.AddPgpKeyContent
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.ErrorMessage
import ai.passman.screens.ui.password.CredentialPromptDialog
import ai.passman.viewmodel.pgp.keys.PgpAddKeyViewModel
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.*
import androidx.navigation.NavController
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch

@Composable
fun AddPgpKeyScreen(navController: NavController, snackbarHostState: SnackbarHostState, presenter: PgpAddKeyViewModel) {
    var errorJob by remember { mutableStateOf<Job?>(null) }
    LaunchedEffect(presenter, snackbarHostState) {
        presenter.navigation.receiveAsFlow().collect { event ->
            errorJob?.cancel()
            when (event) {
                Back -> navController.navigateUp()
                is ErrorMessage -> errorJob = launch { snackbarHostState.showSnackbar(event.message) }
            }
        }
    }

    val currentAlgorithm by presenter.currentAlgorithm.collectAsState()
    val currentLength by presenter.lengthState.collectAsState()
    val lengthOptions by presenter.lengthOptions.collectAsState()
    val name by presenter.nameState.collectAsState()
    val email by presenter.emailState.collectAsState()
    val date by presenter.dateState.collectAsState()
    val password by presenter.password.collectAsState()
    val expirationChecked by presenter.isExpirationChecked.collectAsState()
    val isSavePassToListChecked by presenter.isSavePassToListChecked.collectAsState()
    val isLoading by presenter.isLoading.collectAsState()
    val creationBlocked by presenter.creationBlocked.collectAsState()

    CredentialPromptDialog(
        prompt = presenter.credentialPrompt,
        copyFailed = presenter.copyFailed,
        onConfirm = presenter::confirmCredentialPrompt,
        onCopy = presenter::copyCredential,
        onCancel = presenter::cancelCredentialPrompt,
    )

    fun <T> onEdit(change: (T) -> Unit): (T) -> Unit = { value ->
        errorJob?.cancel()
        change(value)
    }

    AddPgpKeyContent(
        algorithmItems = listOf(
            PgpKeyAlgorithm.RSA_ENCRYPT,
            PgpKeyAlgorithm.ED25519,
            PgpKeyAlgorithm.ECDSA_ECDH,
            PgpKeyAlgorithm.ED25519_X25519,
            PgpKeyAlgorithm.ED448_X448,
        ),
        currentAlgorithm = currentAlgorithm,
        lengthItems = lengthOptions,
        currentLength = currentLength,
        currentExpiryDate = date,
        name = name,
        email = email,
        password = password,
        isExpirationChecked = expirationChecked,
        isSavePassToListChecked = isSavePassToListChecked,
        isLoading = isLoading,
        creationBlocked = creationBlocked,
        onNameChanged = onEdit(presenter::onNameChange),
        onEmailChange = onEdit(presenter::onEmailChange),
        onExpirationChecked = onEdit(presenter::onExpirationEnabled),
        onDateSelected = onEdit(presenter::onDateSelected),
        onAlgorithmSelected = onEdit(presenter::onAlgorithmSelected),
        onLengthSelected = onEdit(presenter::onLengthSelected),
        onPasswordChange = onEdit(presenter::onPasswordTyped),
        onReGenPass = {
            errorJob?.cancel()
            presenter.onReGenPass()
        },
        onSavePasswordChecked = onEdit(presenter::onSavePasswordClicked),
        onCreateClick = {
            errorJob?.cancel()
            presenter.onCreateSubkeyClick()
        },
    )
}
