package ai.passman.screens.ui.passphrase.details

import ai.passman.domain.password.GenerateTotpCode
import ai.passman.viewmodel.passphrase.details.PassDetailsViewModel
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import io.mockk.coEvery
import io.mockk.mockk
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.launch

// Allow time for real Swing dispatch and cold Compose frames on CI.
private const val WAIT_TIMEOUT_MILLIS = 10_000L

/**
 * Asserted only once the details destination has actually left the composition: that disposal is
 * what cancels a snackbar the screen showed itself, and so what the hoisted sink exists to survive.
 */
@OptIn(ExperimentalTestApi::class)
class PassDetailsScreenMessageTest {

    @Test
    fun `the missing-entry message outlives the screen that reported it`() = runComposeUiTest {
        val presenter = PassDetailsViewModel(
            passwordUuid = "gone",
            getPassword = mockk { coEvery { this@mockk.invoke(any()) } returns null },
            updatePassword = mockk(relaxed = true),
            deletePassword = mockk(relaxed = true),
            copyToClipboard = mockk(relaxed = true),
            generateTotpCode = GenerateTotpCode(epochSeconds = { 0L }),
            decodeTotpQrImage = mockk(relaxed = true),
        )
        lateinit var host: SnackbarHostState
        lateinit var nav: NavHostController
        var detailsDisposed = false

        setContent {
            host = remember { SnackbarHostState() }
            nav = rememberNavController()
            val scope = rememberCoroutineScope()
            NavHost(navController = nav, startDestination = "list") {
                composable("list") { Text("list") }
                composable("details") {
                    DisposableEffect(Unit) { onDispose { detailsDisposed = true } }
                    PassDetailsScreen(
                        navController = nav,
                        presenter = presenter,
                        snackbarHostState = host,
                        showMessage = { message -> scope.launch { host.showSnackbar(message) } },
                    )
                }
            }
        }

        runOnIdle { nav.navigate("details") }
        waitUntil(timeoutMillis = WAIT_TIMEOUT_MILLIS) { host.currentSnackbarData != null }
        waitUntil(timeoutMillis = WAIT_TIMEOUT_MILLIS) { detailsDisposed }
        repeat(3) { waitForIdle() }

        assertEquals("That entry could not be opened", host.currentSnackbarData?.visuals?.message)
    }
}
