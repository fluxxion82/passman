package ai.passman.screens.ui.pgp.userid.add

import ai.passman.design.pgp.AddUserIdContent
import ai.passman.viewvo.navigation.Back
import ai.passman.viewmodel.pgp.userid.add.AddUserIdViewModel
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.navigation.NavController
import kotlinx.coroutines.flow.receiveAsFlow

@Composable
fun AddUserIdScreen(navController: NavController, presenter: AddUserIdViewModel) {
    val scope = rememberCoroutineScope()

    LaunchedEffect(scope) {
        presenter.navigation.receiveAsFlow().collect { event ->
            when (event) {
                Back -> navController.navigateUp()
            }
        }
    }

    val pgpKey by presenter.pgpKey.collectAsState()
    val name by presenter.nameState.collectAsState()
    val email by presenter.emailState.collectAsState()
    val password by presenter.passwordState.collectAsState()

    val isLoading by presenter.isLoading.collectAsState()
    val isError by presenter.isError.collectAsState()
    val errorMessage by presenter.errorMessage.collectAsState()

    if (pgpKey == null && isError) Text(errorMessage)
    pgpKey?.let {
        AddUserIdContent(
            pgpKey = it.publicKey,
            name = name,
            email = email,
            password = password,
            isLoading = isLoading,
            errorMessage = if (isError) errorMessage else "",
            onNameChange = presenter::onNameChange,
            onEmailChange = presenter::onEmailChange,
            onPasswordChange = presenter::onPasswordChange,
            onCreateClick = presenter::onCreateClick,
        )
    }
}
