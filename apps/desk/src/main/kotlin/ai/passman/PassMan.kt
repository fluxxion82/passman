package ai.passman

import ai.passman.di.config.buildConfigModule
import ai.passman.di.buildVariantModule
import ai.passman.di.loggingModule
import ai.passman.design.PassmanTheme
import ai.passman.domain.di.domainModule
import ai.passman.platform.di.platformModule
import ai.passman.platform.service.ExpiringClipboard
import ai.passman.repo.Platform
import ai.passman.repo.di.jvmRepoModule
import ai.passman.repo.di.sharedRepoModule
import ai.passman.repo.di.toolsModule
import ai.passman.screens.ui.PassMan
import ai.passman.domain.base.invoke
import ai.passman.domain.initialization.InitializeApplication
import ai.passman.domain.settings.GetThemeMode
import ai.passman.domain.user.lock.RecordUserActivity
import ai.passman.domain.settings.model.ThemeMode
import ai.passman.viewmodel.di.viewModelModule
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.WindowState
import androidx.compose.ui.window.ApplicationScope
import androidx.compose.ui.window.application
import java.io.File
import javax.swing.JOptionPane
import kotlinx.coroutines.InternalCoroutinesApi
import org.koin.core.component.KoinComponent
import org.koin.core.component.inject
import org.koin.core.context.GlobalContext.startKoin

fun main() {
    val app = App()

    // Before a single window is composed, and before anything touches the vault. Two copies of this
    // app against one data directory share a vault file, a prefs node and a credential-store key,
    // and both try to bind the sync listener on the same port - which surfaces to the user as
    // "address already in use" on one device and "Connection reset" on its peer, neither of which
    // mentions a second window being open. Koin is started by App() but every binding is lazy, so
    // nothing has been read or written at this point.
    //
    // A plain dialog rather than a Compose window: this runs before `application { }` exists, and
    // a second instance should not get as far as building a UI.
    if (!InstanceLock().claim(File(app.localPath))) {
        JOptionPane.showMessageDialog(
            null,
            "Passman is already open.\n\nAnother window is using this vault, so this one has not " +
                "started. Switch to it, or close it and try again.\n\n${app.localPath}",
            "Passman",
            JOptionPane.WARNING_MESSAGE,
        )
        return
    }

    // The backstop for a quit that never reaches the close handler - Cmd-Q, a SIGTERM, the dock.
    Runtime.getRuntime().addShutdownHook(Thread { app.flushClipboard() })

    application { PassManApplication(app) }
}

@OptIn(InternalCoroutinesApi::class, ExperimentalFoundationApi::class)
@Composable
private fun ApplicationScope.PassManApplication(app: App) {
    var themeMode by remember { mutableStateOf(ThemeMode.System) }
    var themeModeChangedByUser by remember { mutableStateOf(false) }
    LaunchedEffect(app) {
        app.initApplication()
    }
    LaunchedEffect(app) {
        val stored = app.getThemeMode()
        if (!themeModeChangedByUser) themeMode = stored
    }
    // Every key and pointer event the window sees is "somebody is still here" for the idle lock.
    // Resolved from Koin rather than injected into the composable so the shell keeps its single
    // dependency on `App`; it is one object for the life of the process.
    val recordUserActivity: RecordUserActivity = remember { app.recordUserActivity }
    Window(
        onCloseRequest = {
            app.flushClipboard()
            exitApplication()
        },
        title = "Passman",
        state = WindowState(size = DpSize(800.dp, 800.dp)),
        // Returns false: this observes the key, it never handles it. Anything that consumed here
        // would break the Tab/Enter form navigation in `FormKeyboard`.
        onPreviewKeyEvent = { recordUserActivity(); false },
    ) {
        PassmanTheme(themeMode = themeMode) {
            Box(
                Modifier.fillMaxSize().pointerInput(Unit) {
                    // The Initial pass sees the event before any child does and does not consume
                    // it, so clicks, scrolls and drags reach the UI unchanged.
                    awaitPointerEventScope {
                        while (true) {
                            awaitPointerEvent(PointerEventPass.Initial)
                            recordUserActivity()
                        }
                    }
                }
            ) {
                PassMan(onThemeModeChanged = {
                    themeModeChangedByUser = true
                    themeMode = it
                })
            }
        }
    }
}

class App: KoinComponent {
    val initApplication: InitializeApplication by inject()
    val getThemeMode: GetThemeMode by inject()
    val recordUserActivity: RecordUserActivity by inject()

    /** The profile's data directory, which is what an instance claims. */
    val localPath: String get() = platform.getLocalPath()

    /** Wrapped: a failure on the close path or in the shutdown hook would hang or dirty the quit. */
    fun flushClipboard() {
        runCatching { expiringClipboard.flush() }
    }

    private val platform: Platform by inject()
    private val expiringClipboard: ExpiringClipboard by inject()
    init {
        startKoin {
            modules(
                listOf(
                    // First: everything variant-dependent resolves DesktopProfile from here.
                    buildVariantModule,
                    buildConfigModule,
                    domainModule,
                    loggingModule,
                    viewModelModule,
                    platformModule,
                    toolsModule,
                    jvmRepoModule,
                    sharedRepoModule,
                )
            )
        }
    }
}
