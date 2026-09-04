package ai.passman.viewmodel.home

import ai.passman.logging.KLogger
import ai.passman.domain.keystore.ImportKeystore
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.ImportPgpKey
import ai.passman.domain.user.LogoutUser
import ai.passman.viewmodel.base.BaseViewModel
import ai.passman.viewvo.home.HomeNavigation
import ai.passman.viewvo.home.HomeSection
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch

class HomeViewModel(
    private val importPgpKeys: ImportPgpKey,
    private val importKeystore: ImportKeystore,
    private val logoutUser: LogoutUser,
) : BaseViewModel() {
    val navigation = Channel<HomeNavigation>(Channel.RENDEZVOUS)
    val userMessages = Channel<String>(Channel.BUFFERED)

    fun onPasswordManagement() =
        viewModelScope.launch { navigation.send(HomeNavigation.PasswordManagement) }

    fun onKeystoreClick() =
        viewModelScope.launch { navigation.send(HomeNavigation.KeystoreTools) }

    fun onPgpClick() =
        viewModelScope.launch { navigation.send(HomeNavigation.PgpTools) }

    fun onSettingsClick() =
        viewModelScope.launch { navigation.send(HomeNavigation.Settings) }

    fun onLogoutClick() {
        KLogger.d { "logout" }
        viewModelScope.launch {
            logoutUser(true)
            navigation.send(HomeNavigation.Logout)
        }
    }

    fun importFile(section: HomeSection, selectedFile: String) {
        viewModelScope.launch {
            val outcome = when (section) {
                HomeSection.Pgp -> importPgpKeys(selectedFile)
                HomeSection.Keystore -> importKeystore(selectedFile)
                HomeSection.Passwords, HomeSection.Settings -> null
            }
            if (outcome is Outcome.Error) userMessages.send(outcome.message)
        }
    }

    fun onActionClick(section: HomeSection) {
        viewModelScope.launch {
            when (section) {
                HomeSection.Passwords -> navigation.send(HomeNavigation.AddPass)
                HomeSection.Pgp -> navigation.send(HomeNavigation.AddPgpKey)
                HomeSection.Keystore -> navigation.send(HomeNavigation.AddKeystore)
                HomeSection.Settings -> Unit
            }
        }
    }
}
