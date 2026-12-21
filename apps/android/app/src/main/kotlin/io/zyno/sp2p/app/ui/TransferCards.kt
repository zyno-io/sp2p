// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.ui

import android.content.ClipData
import android.content.ActivityNotFoundException
import android.content.ClipboardManager
import android.net.Uri
import android.widget.Toast
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PersistableBundle
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.background
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.zyno.sp2p.app.state.ExportUi
import io.zyno.sp2p.app.state.Kind
import io.zyno.sp2p.app.state.Status
import io.zyno.sp2p.app.state.TransferUi
import java.time.ZoneId
import java.util.Locale

/** Clock inputs, injectable so fake mode is deterministic. */
data class Clock(val nowMs: () -> Long, val zone: ZoneId, val locale: Locale) {
    companion object {
        fun system() = Clock({ System.currentTimeMillis() }, ZoneId.systemDefault(), Locale.getDefault())
    }
}

@Composable
fun TransferCard(t: TransferUi, clock: Clock, actions: Actions) {
    val send = t.kind == Kind.Send
    val kicker = if (send) "Sending" else "Receiving"
    val meta = describe(t.size, t.isFolder, t.fileCount)
    when (t.status) {
        Status.Preparing -> SectionCard {
            CardHeader(kicker, if (t.fileCount > 0) "Preparing ${t.fileCount} items…" else "Preparing…", t.name)
            ButtonRow { PlainButton("Cancel", actions::cancel) }
        }
        Status.Waiting -> Waiting(t, clock, actions, meta)
        Status.Connecting -> SectionCard {
            val peer = if (t.peerType.isNotEmpty()) "Connected to ${t.peerType}" else "Connecting…"
            CardHeader(kicker, t.name.ifEmpty { peer }, listOf(peer, meta).filter { it.isNotEmpty() }.joinToString(" · "))
            if (t.verifyCode.isNotEmpty()) {
                VerifyBlock(t.verifyCode)
                StatusText("Check that this code matches on the other side.")
            }
            ButtonRow { PlainButton("Cancel", actions::cancel) }
        }
        Status.Approval -> SectionCard {
            val a = t.approval
            val parts = buildList {
                if (a != null) {
                    add(if (a.size >= 0) formatSize(a.size) else "unknown size")
                    if (a.isFolder || a.fileCount > 1) add(plural(a.fileCount, "file", "files"))
                }
            }
            CardHeader("Incoming transfer", a?.name ?: t.name, parts.joinToString(" · "))
            StatusText("Do you want to accept this transfer?")
            if (t.verifyCode.isNotEmpty()) VerifyBlock(t.verifyCode)
            ButtonRow {
                PrimaryButton("Accept", { actions.approve(true) })
                PlainButton("Decline", { actions.approve(false) })
            }
        }
        Status.Relay -> SectionCard {
            CardHeader(kicker, t.name, meta)
            WarningText("No direct connection. Send through the relay? Data stays end-to-end encrypted.")
            ButtonRow {
                PrimaryButton("Use relay", { actions.answerRelay(true) })
                PlainButton("Don't", { actions.answerRelay(false) })
            }
        }
        Status.Transferring -> Progress(t, kicker, meta, actions)
        Status.Done -> Done(t, meta, actions)
        Status.Failed, Status.Cancelled -> SectionCard {
            CardHeader(kicker, t.name.ifEmpty { if (send) "Send" else "Receive" }, meta)
            if (t.status == Status.Cancelled && t.errorMessage.isEmpty()) StatusText("Cancelled.")
            else ErrorBlock(t.errorMessage, t.errorDetail)
            ButtonRow { PlainButton("Dismiss", actions::dismiss) }
        }
    }
}

@Composable
private fun Waiting(t: TransferUi, clock: Clock, actions: Actions, meta: String) {
    val context = LocalContext.current
    SectionCard {
        CardHeader("Sharing", t.name, meta)
        if (t.signaling.isNotEmpty()) {
            WarningText(
                if (t.signaling == "reconnecting") "Reconnecting to the server. The link may not work until it is back."
                else "Server connection: ${t.signaling}",
            )
        }
        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { QrCode(t.shareUrl) }
        Text(
            t.shareUrl,
            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            modifier = Modifier
                .fillMaxWidth()
                .clip(MaterialTheme.shapes.small)
                .background(MaterialTheme.colorScheme.surfaceVariant)
                .padding(12.dp),
        )
        StatusText("Waiting for the receiver. Keep SP2P open.")
        val expires = formatExpiry(t.expiresMs, clock.nowMs(), clock.zone, clock.locale)
        if (expires.isNotEmpty()) StatusText("The link expires $expires.")
        t.rearm?.let {
            WarningText("A receiver failed to connect; the link still works (${it.attempt}/${it.max}).")
        }
        ButtonRow {
            PrimaryButton("Share", { shareLink(context, t.shareUrl) })
            PlainButton("Copy", { copyLink(context, t.shareUrl) })
        }
        ButtonRow { PlainButton("Stop sharing", actions::cancel) }
    }
}

@Composable
private fun Progress(t: TransferUi, kicker: String, meta: String, actions: Actions) {
    SectionCard {
        CardHeader(kicker, t.name, meta)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            when (t.method) {
                "tcp" -> Badge("Direct TCP")
                "webrtc" -> Badge("WebRTC")
            }
            if (t.relayed) Badge("Relayed", warn = true)
        }
        val total = if (t.total > 0) t.total else t.size
        val pct = percent(t.done, total)
        LinearProgressIndicator(
            progress = { pct / 100f },
            modifier = Modifier.fillMaxWidth(),
            trackColor = MaterialTheme.colorScheme.surfaceVariant,
            strokeCap = StrokeCap.Round,
            gapSize = 0.dp,
            drawStopIndicator = {},
        )
        StatusText(if (total > 0) "${formatSize(t.done)} of ${formatSize(total)} · $pct%" else formatSize(t.done))
        if (t.verifyCode.isNotEmpty()) VerifyBlock(t.verifyCode)
        ButtonRow { PlainButton("Cancel", actions::cancel) }
    }
}

@Composable
private fun Done(t: TransferUi, meta: String, actions: Actions) {
    SectionCard {
        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { CheckBadge() }
        if (t.kind == Kind.Send) {
            val detail = listOfNotNull(
                formatSize(t.size).takeIf { t.size >= 0 },
                "in ${formatDuration(t.durationMs)}".takeIf { t.durationMs > 0 },
            ).joinToString(" ")
            Centered("Sent ${t.name}", MaterialTheme.typography.titleLarge, FontWeight.SemiBold)
            if (detail.isNotEmpty()) Centered("($detail)")
        } else {
            val context = LocalContext.current
            Centered("Saved ${t.name}", MaterialTheme.typography.titleLarge, FontWeight.SemiBold)
            val where = t.savedWhere.ifEmpty { t.savedPath }
            if (where.isNotEmpty()) {
                Centered(where, MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
            }
            if (meta.isNotEmpty()) Centered(meta)
            if (t.savedUri.isNotEmpty()) {
                ButtonRow {
                    PrimaryButton("Open", { openSaved(context, t.savedUri, t.savedMime) })
                    PlainButton("Share", { shareSaved(context, t.savedUri, t.savedMime) })
                }
            } else if (t.isFolder && t.savedPath.isNotEmpty()) {
                ExportSection(t.export, actions)
            }
        }
        ButtonRow { PlainButton("Dismiss", actions::dismiss, Modifier.fillMaxWidth()) }
    }
}

@Composable
private fun ExportSection(export: ExportUi, actions: Actions) {
    when (export) {
        ExportUi.None -> {
            StatusText("The folder is in app storage. Copy it to a folder you choose to keep it.")
            ButtonRow { PrimaryButton("Export to…", actions::exportFolder) }
        }
        is ExportUi.Copying -> {
            if (export.total > 0) {
                val pct = percent(export.done, export.total)
                LinearProgressIndicator(
                    progress = { pct / 100f },
                    modifier = Modifier.fillMaxWidth(),
                    trackColor = MaterialTheme.colorScheme.surfaceVariant,
                    strokeCap = StrokeCap.Round,
                    gapSize = 0.dp,
                    drawStopIndicator = {},
                )
                StatusText("Copying ${formatSize(export.done)} of ${formatSize(export.total)} · $pct%")
            } else {
                LinearProgressIndicator(Modifier.fillMaxWidth(), trackColor = MaterialTheme.colorScheme.surfaceVariant)
                StatusText("Preparing the copy…")
            }
            ButtonRow { PlainButton("Cancel export", actions::cancelExport) }
        }
        is ExportUi.Done -> StatusText("Exported ${export.where}.")
        is ExportUi.Failed -> {
            ErrorBlock("Export failed", export.message)
            ButtonRow { PrimaryButton("Try again…", actions::exportFolder) }
        }
    }
}

@Composable
private fun Centered(
    text: String,
    style: androidx.compose.ui.text.TextStyle = MaterialTheme.typography.bodyMedium,
    weight: FontWeight? = null,
) {
    Text(
        text,
        style = style,
        fontWeight = weight,
        color = if (weight == null) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface,
        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun CheckBadge() {
    val ok = okColor
    Box(Modifier.size(56.dp).clip(CircleShape).background(ok.copy(alpha = 0.15f)), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(28.dp)) {
            val w = size.width
            val stroke = Stroke(width = w * 0.12f, cap = StrokeCap.Round)
            val a = Offset(w * 0.12f, w * 0.55f)
            val b = Offset(w * 0.40f, w * 0.80f)
            val c = Offset(w * 0.88f, w * 0.22f)
            drawLine(ok, a, b, stroke.width, StrokeCap.Round)
            drawLine(ok, b, c, stroke.width, StrokeCap.Round)
        }
    }
}

/** Opens a received file with another app, through a read grant on its content URI. */
fun openSaved(context: Context, uri: String, mime: String) {
    val view = Intent(Intent.ACTION_VIEW)
        .setDataAndType(Uri.parse(uri), mime.ifEmpty { "*/*" })
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
    try {
        context.startActivity(view)
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(context, "No app can open this file.", Toast.LENGTH_SHORT).show()
    }
}

fun shareSaved(context: Context, uri: String, mime: String) {
    val u = Uri.parse(uri)
    val send = Intent(Intent.ACTION_SEND)
        .setType(mime.ifEmpty { "*/*" })
        .putExtra(Intent.EXTRA_STREAM, u)
        .apply { clipData = ClipData.newRawUri("", u) }
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    context.startActivity(Intent.createChooser(send, null).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
}

fun shareLink(context: Context, url: String) {
    val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, url)
    context.startActivity(Intent.createChooser(send, null).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
}

/** Copies the link, marked sensitive on Android 13+ so the clipboard preview doesn't show the secret. */
fun copyLink(context: Context, url: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText("SP2P link", url)
    if (Build.VERSION.SDK_INT >= 33) {
        clip.description.extras = PersistableBundle().apply {
            putBoolean(android.content.ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
    }
    cm.setPrimaryClip(clip)
}
