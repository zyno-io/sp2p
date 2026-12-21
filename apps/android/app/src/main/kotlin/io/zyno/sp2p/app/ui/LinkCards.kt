// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.ui

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.zyno.sp2p.app.state.LinkStatus
import io.zyno.sp2p.app.state.LinkUi

/** Receive side, before accepting. Copy mirrors the desktop app. */
@Composable
fun LinkCard(l: LinkUi, actions: Actions) {
    when (l.status) {
        LinkStatus.Loading -> SectionCard {
            CardHeader("Incoming link", "Fetching details…", l.host)
            ButtonRow { PlainButton("Decline", actions::declineLink) }
        }
        LinkStatus.Ready -> SectionCard {
            val meta = describe(l.size, l.isFolder, l.fileCount)
            CardHeader("Ready to receive", l.name, "${if (meta.isNotEmpty()) "$meta · " else ""}from ${l.host}")
            if (!l.defaultServer) {
                WarningText("This link uses another server: ${l.host}. Only continue if you trust it.")
            }
            if (!l.postQuantum) {
                WarningText("This sender uses legacy encryption without post-quantum protection.")
            }
            SaveRow(l.saveTo)
            ButtonRow {
                PrimaryButton("Accept", actions::acceptLink)
                PlainButton("Decline", actions::declineLink)
            }
        }
        LinkStatus.Unavailable -> SectionCard {
            CardHeader("Incoming link", "Details unavailable", l.host)
            ErrorBlock(l.errorMessage, l.errorDetail)
            SaveRow(l.saveTo)
            ButtonRow {
                PlainButton("Retry", actions::retryPreview)
                PrimaryButton("Accept anyway", actions::acceptLink)
            }
            ButtonRow { PlainButton("Decline", actions::declineLink) }
        }
        LinkStatus.Invalid -> SectionCard {
            CardHeader("Incoming link", "Can't open this link", l.host)
            ErrorBlock(l.errorMessage, l.errorDetail)
            ButtonRow { PlainButton("Dismiss", actions::dismiss) }
        }
    }
}

@Composable
private fun SaveRow(saveTo: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Save to:", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(saveTo, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
    }
}
