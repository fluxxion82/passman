package ai.passman.design.core

import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.offset

@Composable
internal fun Modifier.authFormPadding(): Modifier = this
    // verticalScroll needs a finite height even when the parent supplies no limit.
    .heightIn(max = LocalWindowInfo.current.containerDpSize.height)
    .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom))
    .layout { measurable, constraints ->
        // 100dp matches the welcome screen's title and clears the floating back bar; it gives way
        // only when the keyboard leaves too little room for the form.
        val top = (constraints.maxHeight - 120.dp.roundToPx()).coerceIn(0, 100.dp.roundToPx())
        val placeable = measurable.measure(constraints.offset(vertical = -top))
        layout(placeable.width, placeable.height + top) {
            placeable.placeRelative(0, top)
        }
    }
