package ai.passman.screens.ui.pgp

import ai.passman.design.pgp.DeleteKeyContent
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.v2.runComposeUiTest
import kotlin.test.Test

@OptIn(ExperimentalTestApi::class)
class PgpDeletionScreenTest {
    @Test
    fun deleteKeyConfirmation_warnsThatSyncCanRestoreTheFile() = runComposeUiTest {
        setContent {
            DeleteKeyContent(
                isError = false,
                errorMessage = "",
                onConfirmDeleteClick = {},
                onCancelClick = {},
            )
        }

        onNodeWithText("Sync can restore this file from another device.", substring = true)
            .assertExists("the PGP deletion confirmation must explain that sync can restore the file")
            .assertIsDisplayed()
    }
}
