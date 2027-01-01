package ai.passman.design.pass

import ai.passman.design.core.utils.colorizeString
import ai.passman.design.passmanColors
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.input.TransformedText
import androidx.compose.ui.text.input.VisualTransformation

@Composable
internal fun rememberPasswordColorTransformation(): VisualTransformation {
    val digitColor = MaterialTheme.colorScheme.primary
    val letterColor = MaterialTheme.colorScheme.onSurface
    val symbolColor = MaterialTheme.passmanColors.warning
    return remember(digitColor, letterColor, symbolColor) {
        VisualTransformation { text ->
            TransformedText(
                colorizeString(text.text, digitColor, letterColor, symbolColor),
                OffsetMapping.Identity,
            )
        }
    }
}
