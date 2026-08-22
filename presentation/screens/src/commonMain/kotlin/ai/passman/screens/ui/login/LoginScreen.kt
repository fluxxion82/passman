package ai.passman.screens.ui.login

import ai.passman.design.login.LoginContent
import ai.passman.screens.ui.Home
import ai.passman.logging.KLogger
import ai.passman.viewmodel.login.LoginViewModel
import ai.passman.viewvo.login.LoginNavigation
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.*
import androidx.navigation.NavController
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch

@Composable
fun LoginScreen(navController: NavController, presenter: LoginViewModel, snackbarHostState: SnackbarHostState) {
    val scope = rememberCoroutineScope()

    LaunchedEffect(scope) {
        presenter.navigation.receiveAsFlow().collect { navState ->
            when (navState) {
                is LoginNavigation.GoToHome -> {
                    KLogger.i { "Go to home screen" }
                    // Everything up to and including the graph's start destination, rather than
                    // `popUpTo<Splash>`: after an idle lock the stack was cleared down to Login and
                    // there is no Splash entry to pop, so the named form silently did nothing and
                    // left the login screen sitting under Home for Back to find.
                    navController.navigate(Home) {
                        popUpTo(navController.graph.startDestinationId) {
                            inclusive = true
                        }
                    }
                }

                is LoginNavigation.LoginError -> launch {
                    snackbarHostState.showSnackbar(navState.message)
                }
            }
        }
    }

    val isLoading by presenter.isLoading.collectAsState()
    val knownUsernames by presenter.knownUsernames.collectAsState()
    val canBioAuth by presenter.canBioAuth.collectAsState()
    val biometricOfferVisible by presenter.biometricOfferVisible.collectAsState()
    val isEnrollingBiometric by presenter.isEnrollingBiometric.collectAsState()

    LoginContent(
        userName = presenter.username,
        password = presenter.password,
        isLoading = isLoading,
        knownUsernames = knownUsernames,
        canBioAuth = canBioAuth,
        biometricOfferVisible = biometricOfferVisible,
        isEnrollingBiometric = isEnrollingBiometric,
        onUsernameChange = presenter::onUsernameChange,
        onPasswordChange = presenter::onPasswordChange,
        onLogin = presenter::onLogin,
        onBioAuth = presenter::onBioAuth,
        onBiometricOfferAccepted = presenter::onBiometricOfferAccepted,
        onBiometricOfferDeclined = presenter::onBiometricOfferDeclined,
    )
}
