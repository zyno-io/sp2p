// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.ui

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.unit.dp
import io.zyno.sp2p.app.state.UiState

@Composable
fun HomeCards(home: UiState.Home, actions: Actions) {
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        if (home.notice.isNotEmpty()) WarningText(home.notice)
        SendCard(actions)
        ReceiveCard(home.receiveError, actions)
    }
}

@Composable
private fun SendCard(actions: Actions) {
    SectionCard {
        CardHeader("Send", "Share files", "End-to-end encrypted, even if relayed.")
        ButtonRow {
            PrimaryButton("Photos & videos", actions::pickPhotos, Modifier.weight(1f))
            PlainButton("Files…", actions::pickFiles, Modifier.weight(1f))
        }
    }
}

@Composable
private fun ReceiveCard(error: String, actions: Actions) {
    // Plain remember: an unsubmitted link (it holds the secret) must not land in the saved-state Bundle.
    var text by remember { mutableStateOf("") }
    val context = LocalContext.current
    val open = {
        val v = text.trim()
        if (v.isNotEmpty()) {
            text = ""
            actions.openLink(v)
        }
    }
    SectionCard {
        CardHeader("Receive", "Open a link")
        OutlinedTextField(
            value = text,
            onValueChange = { text = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Paste a link or code") },
            placeholder = { Text("https://sp2p.io/r#… or a code", maxLines = 1) },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            keyboardOptions = KeyboardOptions(
                capitalization = KeyboardCapitalization.None,
                autoCorrectEnabled = false,
                keyboardType = KeyboardType.Uri,
                imeAction = ImeAction.Go,
            ),
            keyboardActions = KeyboardActions(onGo = { open() }),
            isError = error.isNotEmpty(),
            supportingText = if (error.isNotEmpty()) ({ Text(error) }) else null,
        )
        ButtonRow {
            PrimaryButton("Open", open, Modifier.weight(1f))
            // The clipboard is read only here, on this tap.
            PlainButton("Paste", {
                val pasted = readClipboardText(context)
                if (pasted.isNotEmpty()) actions.openLink(pasted)
            }, Modifier.weight(1f))
        }
    }
}

private fun readClipboardText(context: Context): String {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = cm.primaryClip ?: return ""
    if (clip.itemCount == 0) return ""
    return clip.getItemAt(0).coerceToText(context)?.toString()?.trim().orEmpty()
}
