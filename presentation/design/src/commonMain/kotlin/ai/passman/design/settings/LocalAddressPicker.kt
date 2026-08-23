package ai.passman.design.settings

import ai.passman.domain.settings.model.LocalAddress
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * The addresses a peer might reach this device on, with the advertised one selected.
 *
 * The list is only drawn when there is a real choice to make. One candidate — or none, on a host
 * whose enumeration came back empty — is the ordinary case, and a radio group of one is noise on a
 * screen whose job is to show an address.
 *
 * The ranked head stays selected until the user says otherwise. It is right on nearly every network,
 * and this exists for the case where it is not: with a full-tunnel VPN up the tunnel carries the
 * default route and ranks first, and a container bridge like Docker's `172.17/16` is site-local and
 * indistinguishable from a LAN by address alone. Both look perfectly plausible on screen while no
 * peer can reach either.
 */
@Composable
fun LocalAddressPicker(
    addresses: List<LocalAddress>,
    selected: String,
    onSelected: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    if (addresses.size < 2) return

    Column(
        modifier = modifier.fillMaxWidth().selectableGroup(),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(
            modifier = Modifier.padding(bottom = 2.dp),
            text = "Peer can't connect? Try another address:",
            fontSize = 12.sp,
            color = MaterialTheme.colorScheme.onSurface,
        )
        addresses.forEach { candidate ->
            val isSelected = candidate.address == selected
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .selectable(
                        selected = isSelected,
                        role = Role.RadioButton,
                        onClick = { onSelected(candidate.address) },
                    )
                    .padding(vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                // Null onClick: the whole row carries the click and the semantics, so a button that
                // also handled it would be a second focusable target for the same action.
                RadioButton(selected = isSelected, onClick = null)
                Column(modifier = Modifier.padding(start = 8.dp)) {
                    Text(
                        text = candidate.label,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 14.sp,
                        fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                    )
                    // The one hint worth spending a line on. "Carries this machine's internet
                    // traffic" is what makes an address the default pick, and it is also exactly
                    // what a VPN tunnel steals — so it reads as a reason either way rather than as
                    // a recommendation.
                    if (candidate.onDefaultRoute) {
                        Text(
                            text = "carries this device's internet traffic",
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                }
            }
        }
    }
}
