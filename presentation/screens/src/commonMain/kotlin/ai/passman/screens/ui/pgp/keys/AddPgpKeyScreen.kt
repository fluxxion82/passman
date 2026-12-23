package ai.passman.screens.ui.pgp.keys

import ai.passman.design.dialog.CredentialDialog
import ai.passman.design.dialog.DialogCredential
import ai.passman.design.pgp.AddPgpKeyContent
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.ErrorMessage
import ai.passman.viewmodel.credential.CredentialPrompt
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

    val credentialPrompt by presenter.credentialPrompt.collectAsState()
    credentialPrompt?.let { prompt ->
        val keep = prompt is CredentialPrompt.KeepBeforeCreating
        val message = when (prompt) {
            is CredentialPrompt.KeepBeforeCreating ->
                "You used the password generator on this form. Copy the current password and paste it somewhere safe now. " +
                    "The clipboard may be cleared after a short time. If the app locks or this screen closes " +
                    "before the password is saved, Passman cannot show it again."
            is CredentialPrompt.SaveUnconfirmed -> if (prompt.saveAttempted) {
                "${prompt.publicationMessage} Passman could not confirm that the password reached your password list. " +
                    "It may or may not be there. Check the list before adding it by hand."
            } else {
                "${prompt.publicationMessage} The password was not added to your password list."
            }
        }
        key(prompt) {
            val copyFailed by presenter.copyFailed.collectAsState()
            CredentialDialog(
                title = when {
                    keep -> "Keep your generated password"
                    (prompt as? CredentialPrompt.SaveUnconfirmed)?.saveAttempted == false -> "Password not saved"
                    else -> "Password save unconfirmed"
                },
                message = message,
                credentials = prompt.credentials.map { DialogCredential(it.label, it.value) },
                copyFailed = copyFailed,
                confirmLabel = "I have kept it",
                onConfirm = { presenter.confirmCredentialPrompt(prompt) },
                onCopy = presenter::copyCredential,
                onCancel = if (keep) presenter::cancelCredentialPrompt else null,
            )
        }
    }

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
