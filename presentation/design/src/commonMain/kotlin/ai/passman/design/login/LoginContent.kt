package ai.passman.design.login

import ai.passman.design.biometric.BiometricEnrolmentOfferDialog
import ai.passman.design.core.BiometricUnlockAction
import ai.passman.design.core.PasswordVisibilityToggle
import ai.passman.design.core.authFormPadding
import ai.passman.design.core.formKeyboardNavigation
import ai.passman.design.core.passmanButtonColors

import ai.passman.design.core.passmanTextFieldColors
import ai.passman.design.util.autoFocusFormOnShow

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenu
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.ripple
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
@OptIn(ExperimentalMaterial3Api::class)
@Suppress("MagicNumber")
fun LoginContent(
    userName: String,
    password: String,
    isLoading: Boolean,
    knownUsernames: List<String> = emptyList(),
    /**
     * Only true when the account named in the field has a biometric enrolment this device can
     * actually use. Defaulted so previews and any caller without the plumbing get the same screen
     * as a device with no sensor.
     */
    canBioAuth: Boolean = false,
    /**
     * The one-time enrolment offer, raised between a successful password login and the jump into
     * the app. Defaulted off so previews and any caller without the plumbing never see it.
     */
    biometricOfferVisible: Boolean = false,
    isEnrollingBiometric: Boolean = false,
    onUsernameChange: (String) -> Unit,
    onPasswordChange: (String) -> Unit,
    onLogin: () -> Unit,
    onBioAuth: () -> Unit = {},
    onBiometricOfferAccepted: () -> Unit = {},
    onBiometricOfferDeclined: () -> Unit = {},
) {
    var passwordVisibility by remember { mutableStateOf(false) }
    val focusManager = LocalFocusManager.current
    val usernameFocusRequester = remember { FocusRequester() }
    val passwordFocusRequester = remember { FocusRequester() }
    var suggestionsRequested by remember { mutableStateOf(false) }
    val filteredUsernames = remember(userName, knownUsernames) {
        // An input that exactly equals a known account (the prefill, or a completed pick)
        // should offer the OTHER accounts, not substring-filter them all away.
        val exactMatch = knownUsernames.any { it == userName }
        knownUsernames.filter { username ->
            username != userName &&
                (userName.isBlank() || exactMatch || username.contains(userName, ignoreCase = true))
        }
    }
    // Not gated on field focus: the trailing chevron must open the menu on a fresh,
    // unfocused screen, and losing focus already clears suggestionsRequested below.
    val usernameMenuExpanded = suggestionsRequested && filteredUsernames.isNotEmpty()

    var usernameEdited by remember { mutableStateOf(false) }
    val usernamePrefilled = userName.isNotEmpty() && !usernameEdited
    // On desktop, focus the password when a remembered username is available before any edits.
    if (autoFocusFormOnShow) {
        LaunchedEffect(usernamePrefilled) {
            if (usernamePrefilled) {
                passwordFocusRequester.requestFocus()
            } else if (!usernameEdited) {
                usernameFocusRequester.requestFocus()
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.primary)
            .authFormPadding()
            // Root-first preview Tab beats the expanded menu anchor's own Tab consume, so Tab
            // always walks username → password → Login; Enter submits from either field. The
            // explicit suggestionsRequested clear is belt-and-braces against the trailing Enter
            // KeyUp re-toggling the menu on the (now unfocused) anchor.
            .formKeyboardNavigation(
                onSubmit = {
                    if (!isLoading) {
                        suggestionsRequested = false
                        onLogin()
                        true
                    } else {
                        false
                    }
                },
            )
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            modifier = Modifier,
            text = "PassMan", // stringResource(id = R.string.app_name),
            color = MaterialTheme.colorScheme.onPrimary,
            fontSize = 18.sp,
            fontWeight = FontWeight.Bold,
        )

        ExposedDropdownMenuBox(
            expanded = usernameMenuExpanded,
            // Anchor taps and the box's BackHandler both route here; a no-op strands the menu
            // closed and swallows system back while it is open.
            onExpandedChange = { suggestionsRequested = it },
        ) {
            TextField(
                modifier = Modifier
                    .padding(0.dp, 50.dp, 0.dp, 0.dp)
                    .menuAnchor(ExposedDropdownMenuAnchorType.PrimaryEditable)
                    .onGloballyPositioned { anchor ->
                        // The keyboard can scroll a still-visible field into view while its menu opens.
                        if (suggestionsRequested && anchor.boundsInWindow().isEmpty) {
                            suggestionsRequested = false
                        }
                    }
                    .focusRequester(usernameFocusRequester)
                    // Closes on blur, but does not open on focus. Focus is not a request to see
                    // other accounts — it is where typing goes, and on desktop it happens by
                    // itself the moment the screen appears, so the menu greeted every arrival
                    // covering the field it belongs to. The two things that *are* requests still
                    // open it: typing (onValueChange) and the chevron.
                    .onFocusChanged { if (!it.isFocused) suggestionsRequested = false },
                value = userName,
                onValueChange = {
                    usernameEdited = true
                    suggestionsRequested = true
                    onUsernameChange(it)
                },
                colors = passmanTextFieldColors(),
                label = {
                    Text("Username", color = MaterialTheme.colorScheme.onSurface) // stringResource(R.string.username_hint)
                },
                trailingIcon = {
                    // Shown when there is something to show, rather than when more than one
                    // account exists. Those differ in the case that now matters: one saved
                    // account, prefilled, and the user clears the field. The list has an entry to
                    // offer and, with focus no longer opening the menu, the chevron is the only
                    // way to ask for it.
                    if (filteredUsernames.isNotEmpty()) {
                        ExposedDropdownMenuDefaults.TrailingIcon(
                            expanded = usernameMenuExpanded,
                            modifier = Modifier.menuAnchor(ExposedDropdownMenuAnchorType.SecondaryEditable),
                        )
                    }
                },
                // singleLine (not maxLines=1) so a hardware Enter runs the field's no-op IME
                // action and bubbles up to formKeyboardNavigation instead of committing "\n".
                singleLine = true,
            )

            // Desktop keyboard navigation into this focusable popup is unsupported: M3 focus
            // handoff blurs the anchor and closes the menu through onFocusChanged.
            // Styling params are additive only — the stock panel had no border and near-zero
            // contrast against the anchor's surface (1.17:1 light / 1.10:1 dark), so the border
            // and shadow carry the panel's shape. This screen's backdrop is the primary blue:
            // the border reads 4.05:1 inward against the smoke fill (light) / 5.79:1 (ash on
            // the dark panel), while the outer edge against primary is carried by the 6dp
            // shadow rather than the border (steel on deepSkyBlue is only 2.23:1).
            ExposedDropdownMenu(
                expanded = usernameMenuExpanded,
                onDismissRequest = { suggestionsRequested = false },
                shape = MaterialTheme.shapes.medium,
                // Matches MenuDefaults today; pinned so a token-role change upstream cannot
                // silently retint the panel.
                containerColor = MaterialTheme.colorScheme.surfaceContainer,
                shadowElevation = 6.dp,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            ) {
                filteredUsernames.forEach { username ->
                    DropdownMenuItem(
                        text = { Text(username, color = MaterialTheme.colorScheme.onSurface) },
                        onClick = {
                            onUsernameChange(username)
                            suggestionsRequested = false
                            passwordFocusRequester.requestFocus()
                        },
                    )
                }
            }
        }

        TextField(
            modifier = Modifier
                .padding(0.dp, 10.dp, 0.dp, 0.dp)
                .focusRequester(passwordFocusRequester)
                .background(MaterialTheme.colorScheme.surface),
            value = password,
            onValueChange = onPasswordChange,
            colors = passmanTextFieldColors(),
            visualTransformation = if (passwordVisibility) {
                VisualTransformation.None
            } else {
                PasswordVisualTransformation()
            },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            // Two actions, so a Row rather than the single slot the field expects. The fingerprint
            // sits where a banking app puts it — inside the field the password would otherwise be
            // typed into — because a button below the form is a button nobody looks for.
            trailingIcon = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    PasswordVisibilityToggle(
                        visible = passwordVisibility,
                        onToggle = { passwordVisibility = !passwordVisibility },
                        contentDescription = "password visibility",
                    )
                    if (canBioAuth) {
                        BiometricUnlockAction(
                            onClick = {
                                // Same focus clear as the Login button: the system prompt takes the
                                // window, and returning to a screen with a stale soft keyboard over
                                // it is jarring.
                                focusManager.clearFocus()
                                onBioAuth()
                            },
                        )
                    }
                }
            },
            label = {
                Text("Password", color = MaterialTheme.colorScheme.onSurface) // stringResource(R.string.password_hint)
            },
            singleLine = true,
        )

        if (isLoading) {
            CircularProgressIndicator(
                modifier = Modifier
                    .wrapContentSize()
                    .padding(start = 50.dp, top = 50.dp, end = 50.dp),
                // The screen root is primary; the spinner's default primary color vanishes on it.
                color = MaterialTheme.colorScheme.onPrimary,
            )
        } else {
            Button(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 50.dp, top = 50.dp, end = 50.dp)
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = ripple(bounded = false),
                        onClick = {}
                    ),
                shape = RoundedCornerShape(80),
                colors = passmanButtonColors(containerColor = MaterialTheme.colorScheme.surface),
                onClick = {
                    focusManager.clearFocus()
                    onLogin()
                }
            ) {
                Text(
                    text = "Login", // stringResource(R.string.login)
                    fontSize = 18.sp,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.Bold
                )
            }
        }

        if (biometricOfferVisible) {
            BiometricEnrolmentOfferDialog(
                isEnrolling = isEnrollingBiometric,
                onEnable = onBiometricOfferAccepted,
                onNotNow = onBiometricOfferDeclined,
            )
        }
    }
}
