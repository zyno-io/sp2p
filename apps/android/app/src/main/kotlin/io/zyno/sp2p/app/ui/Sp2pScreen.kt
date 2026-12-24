// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.zyno.sp2p.app.state.AppInfo
import io.zyno.sp2p.app.state.UiState

/**
 * The whole app UI as a pure function of [state]: the real app and the fake
 * screenshot states render exactly this.
 */
@Composable
fun Sp2pScreen(
    state: UiState,
    info: AppInfo,
    clock: Clock,
    actions: Actions,
    modifier: Modifier = Modifier,
) {
    Surface(modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Box(Modifier.fillMaxSize().verticalScroll(rememberScrollState()), contentAlignment = Alignment.TopCenter) {
            Column(
                Modifier.widthIn(max = 560.dp).fillMaxWidth().padding(horizontal = 16.dp, vertical = 20.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text(
                    "SP2P",
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onBackground,
                )
                when (state) {
                    is UiState.Home -> HomeCards(state, actions)
                    is UiState.Link -> LinkCard(state.link, actions)
                    is UiState.Transfer -> TransferCard(state.transfer, clock, actions)
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    val dim = MaterialTheme.colorScheme.onSurfaceVariant
                    Text("v${info.version}", style = MaterialTheme.typography.labelMedium, color = dim)
                    Text("Server: ${info.server}", style = MaterialTheme.typography.labelMedium, color = dim)
                }
                PrivacyLink()
            }
        }
    }
}

/** Both app stores require a link to the policy inside the app. */
@Composable
private fun PrivacyLink() {
    val uriHandler = LocalUriHandler.current
    Text(
        "Privacy policy",
        Modifier
            .clickable(role = Role.Button) {
                // Throws when the device has no browser.
                runCatching { uriHandler.openUri("https://sp2p.io/privacy") }
            }
            .padding(vertical = 12.dp),
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.primary,
    )
}
