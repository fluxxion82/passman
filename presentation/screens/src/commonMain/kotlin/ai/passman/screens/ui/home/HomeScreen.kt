package ai.passman.screens.ui.home

import ai.passman.design.core.getFileHandler
import ai.passman.design.core.model.MenuItem
import ai.passman.design.home.MainContent
import ai.passman.screens.ui.*
import ai.passman.screens.ui.passphrase.add.AddPassEntryScreen
import ai.passman.viewmodel.home.HomeViewModel
import ai.passman.viewvo.home.HomeNavigation
import ai.passman.viewvo.home.HomeSection
import ai.passman.viewmodel.passphrase.add.AddPassEntryViewModel
import ai.passman.domain.settings.model.ThemeMode
import androidx.compose.foundation.layout.RowScope
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.*
import androidx.navigation.NavController
import androidx.navigation.NavDestination.Companion.hasRoute
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import org.koin.compose.viewmodel.koinViewModel
import org.koin.core.annotation.KoinExperimentalAPI

private val passwordMenuItem = MenuItem("Password Management")
private val pgpMenuItem = MenuItem("PGP Tools")
private val keystoreMenuItem = MenuItem("Keystore")
private val settingsMenuItem = MenuItem("Settings")
private val logoutMenuItem = MenuItem("Logout")

val menuList = listOf(passwordMenuItem, pgpMenuItem, keystoreMenuItem, settingsMenuItem, logoutMenuItem)

@OptIn(KoinExperimentalAPI::class)
@Composable
fun HomeScreen(
    outNavController: NavController,
    presenter: HomeViewModel,
    onThemeModeChanged: (ThemeMode) -> Unit,
) {
    val navController = rememberNavController()
    val scope = rememberCoroutineScope()

    LaunchedEffect(scope) {
        presenter.navigation.receiveAsFlow().collect { event ->
            when (event) {
                HomeNavigation.KeystoreTools -> navController.navigate(KeystoreGraph)
                HomeNavigation.PgpTools -> navController.navigate(PgpGraph)
                HomeNavigation.PasswordManagement -> navController.navigate(PasswordGraph)
                HomeNavigation.AddPass -> navController.navigate(AddPassEntry)
                HomeNavigation.AddPgpKey -> navController.navigate(CreatePgpKey)
                HomeNavigation.AddKeystore -> navController.navigate(CreateKeystore)
                HomeNavigation.Settings -> navController.navigate(SettingsGraph)
                HomeNavigation.Logout -> outNavController.navigate(Splash) {
                    popUpTo<Home> {
                        inclusive = true
                    }
                }
            }
        }
    }

    val screenTitle = remember { mutableStateOf("PassMan") }
    var currentSection by remember { mutableStateOf(HomeSection.Passwords) }
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val snackbarHostState = remember { SnackbarHostState() }
    val showDrawer = remember { mutableStateOf(true) }
    val showBack = remember { mutableStateOf(false) }
    val showActionButton = remember { mutableStateOf(true) }
    val topBarActions = remember { mutableStateOf<@Composable RowScope.() -> Unit>({}) }
    val topBarOverride = remember { mutableStateOf<(@Composable () -> Unit)?>(null) }

    LaunchedEffect(presenter) {
        presenter.userMessages.receiveAsFlow().collect { message ->
            snackbarHostState.showSnackbar(message)
        }
    }

    // Scoped to HomeScreen, so it outlives every destination in the NavHost below.
    val showMessage: (String) -> Unit =
        remember { { message: String -> scope.launch { snackbarHostState.showSnackbar(message) } } }

    val updateTitleText = remember {
        val updateTitle: (String, Boolean) -> Unit = { title, action ->
            showDrawer.value= true
            showBack.value = false

            showActionButton.value = action
            screenTitle.value = title
        }

        updateTitle
    }

    DisposableEffect(navController) {
        val listener = NavController.OnDestinationChangedListener { _, destination, _ ->
            topBarActions.value = {}
            topBarOverride.value = null
            // Hierarchy walk so nested destinations resolve to their graph. The listener also fires
            // for the current destination as it is added, so a recreation restores this too.
            currentSection = when {
                destination.hierarchy.any { it.hasRoute(PgpGraph::class) } -> HomeSection.Pgp
                destination.hierarchy.any { it.hasRoute(KeystoreGraph::class) } -> HomeSection.Keystore
                destination.hierarchy.any { it.hasRoute(SettingsGraph::class) } -> HomeSection.Settings
                else -> HomeSection.Passwords
            }
            when {
                destination.hasRoute(Settings::class) -> updateTitleText("Settings", false)
                destination.hasRoute(PasswordHome::class) -> updateTitleText("Passwords", true)
                destination.hasRoute(PgpHome::class) -> updateTitleText("PGP", true)
                destination.hasRoute(KeystoreHome::class) -> updateTitleText("KeyStores", true)
                else -> showActionButton.value = false
            }
        }
        navController.addOnDestinationChangedListener(listener)
        onDispose { navController.removeOnDestinationChangedListener(listener) }
    }

    // Composed unconditionally: the Android actual registers an activity-result launcher, and one
    // registered only while a branch is taken drops the result the pick was launched for. The
    // section is latched at the tap for the same reason: staging outlives a section change, and
    // the one current when the file lands may have no importer to hand it to.
    val importSection = remember { mutableStateOf(HomeSection.Passwords) }
    val importHandler = getFileHandler { path -> presenter.importFile(importSection.value, path) }

    MainContent(
        title = screenTitle.value,
        menuItems = menuList,
        showDrawer = showDrawer.value,
        showBackButton = showBack.value,
        showActionButton = showActionButton.value,
        drawerState = drawerState,
        snackbarHostState = snackbarHostState,
        fabMenu = if (currentSection == HomeSection.Pgp || currentSection == HomeSection.Keystore) mapOf(
            "Import" to {
                importSection.value = currentSection
                importHandler.openFilePicker()
            },
            "Create" to { presenter.onActionClick(currentSection) },
        ) else mapOf(),
        onMenuItemClick = {
            when (it) {
                passwordMenuItem -> presenter.onPasswordManagement()
                pgpMenuItem -> presenter.onPgpClick()
                keystoreMenuItem -> presenter.onKeystoreClick()
                settingsMenuItem -> presenter.onSettingsClick()
                logoutMenuItem -> presenter.onLogoutClick()
            }
        },
        onActionButtonClick = {
            presenter.onActionClick(currentSection)
        },
        onLeftButtonClick =  {
            if (showDrawer.value) {
                scope.launch {
                    drawerState.open()
                }
            } else if (showBack.value) {
                navController.navigateUp()
            }
        },
        topBarActions = topBarActions.value,
        topBarOverride = topBarOverride.value,
    ) {
        NavHost(
            navController = navController,
            startDestination = PasswordGraph,
        ) {
            passwordGraph(
                navController = navController,
                snackbarHostState = snackbarHostState,
                showMessage = showMessage,
                showDrawer = showDrawer,
                showBack = showBack,
                topBarActions = topBarActions,
                topBarOverride = topBarOverride,
            )

            pgpGraph(
                navController = navController,
                snackbarHostState = snackbarHostState,
                showDrawer = showDrawer,
                showBack = showBack,
                topBarActions = topBarActions,
                topBarOverride = topBarOverride,
            )

            keystoreGraph(
                navController = navController,
                snackbarHostState = snackbarHostState,
                showDrawer = showDrawer,
                showBack = showBack,
                topBarActions = topBarActions,
                topBarOverride = topBarOverride,
            )

            settingsGraph(
                navController = navController,
                snackbarHostState = snackbarHostState,
                showDrawer = showDrawer,
                showBack = showBack,
                onThemeModeChanged = onThemeModeChanged,
            )

            composable<AddPassEntry> {
                LaunchedEffect(Unit) {
                    showDrawer.value = false
                    showBack.value = true
                    showActionButton.value = false
                }

                // koinViewModel, NOT getKoin().get(): a bare factory get() mints a fresh view
                // model on every recomposition of this destination (and setting showBack above
                // recomposes HomeScreen), so the screen and any remembered callback ended up
                // talking to different instances — a picked QR filled a view model nothing
                // was displaying.
                val presenter: AddPassEntryViewModel = koinViewModel()
                AddPassEntryScreen(
                    navController = navController,
                    presenter = presenter,
                    snackbarHostState = snackbarHostState,
                )
            }
        }
    }
}
