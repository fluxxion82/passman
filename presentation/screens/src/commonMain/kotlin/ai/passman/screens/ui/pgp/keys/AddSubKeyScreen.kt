package ai.passman.screens.ui.pgp.keys

import ai.passman.design.pgp.AddSubKeyContent
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.ErrorMessage
import ai.passman.viewmodel.pgp.keys.PgpAddSubKeyViewModel
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.navigation.NavController
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch

@Composable
fun AddSubKeyScreen(navController: NavController, snackbarHostState: SnackbarHostState, presenter: PgpAddSubKeyViewModel) {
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

    val key by presenter.pgpKey.collectAsState()
    val keyError by presenter.keyError.collectAsState()
    val currentAlgorithm by presenter.currentAlgorithm.collectAsState()
    val currentLength by presenter.lengthState.collectAsState()
    val lengthOptions by presenter.lengthOptions.collectAsState()
    val date by presenter.dateState.collectAsState()
    val password by presenter.passwordState.collectAsState()
    val expirationChecked by presenter.expirationSet.collectAsState()
    val isLoading by presenter.isLoading.collectAsState()

    fun <T> onEdit(change: (T) -> Unit): (T) -> Unit = { value ->
        errorJob?.cancel()
        change(value)
    }

    if (key == null && keyError.isNotBlank()) Text(keyError)
    key?.let {
        AddSubKeyContent(
            keyPair = it,
            // Only RSA can be added to an existing ring.
            algorithmItems = listOf(PgpKeyAlgorithm.RSA_SIGN, PgpKeyAlgorithm.RSA_ENCRYPT),
            currentAlgorithm = currentAlgorithm,
            lengthItems = lengthOptions,
            currentLength = currentLength,
            currentExpiryDate = date,
            password = password,
            isExpirationEnabled = expirationChecked,
            isLoading = isLoading,
            onExpirationChecked = onEdit(presenter::onExpirationEnabled),
            onDateSelected = onEdit(presenter::onDateSelected),
            onAlgorithmSelected = onEdit(presenter::onAlgorithmSelected),
            onLengthSelected = onEdit(presenter::onLengthSelected),
            onPasswordChange = onEdit(presenter::onPasswordChanged),
            onCreateClick = {
                errorJob?.cancel()
                presenter.onCreateSubkeyClick()
            },
        )
    }
}
