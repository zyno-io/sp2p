// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.ui

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.zyno.sp2p.app.state.Kind
import io.zyno.sp2p.app.state.Status
import io.zyno.sp2p.app.state.Step
import io.zyno.sp2p.app.state.TransferUi

enum class StepStatus(val spoken: String) {
    Pending("Not started"),
    Active("In progress"),
    Done("Done"),
    Failed("Failed"),
}

/** One line of the status list: a marker, a title and an optional detail. */
@Composable
fun StepRow(state: StepStatus, title: String, detail: String, animate: Boolean) {
    val label = if (detail.isEmpty()) title else "$title. $detail"
    Row(
        Modifier.fillMaxWidth().clearAndSetSemantics {
            contentDescription = label
            stateDescription = state.spoken
        },
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Marker(state, animate)
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = if (state == StepStatus.Active) FontWeight.SemiBold else FontWeight.Normal,
                color = when (state) {
                    StepStatus.Active -> MaterialTheme.colorScheme.onSurface
                    StepStatus.Failed -> MaterialTheme.colorScheme.error
                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
            if (detail.isNotEmpty()) {
                Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun Marker(state: StepStatus, animate: Boolean) {
    val pending = MaterialTheme.colorScheme.outline
    val active = MaterialTheme.colorScheme.primary
    val done = okColor
    val failed = MaterialTheme.colorScheme.error
    val mark = MaterialTheme.colorScheme.surface
    var modifier = Modifier.padding(top = 3.dp).size(18.dp)
    if (state == StepStatus.Active && animate) {
        val alpha by rememberInfiniteTransition(label = "step").animateFloat(
            initialValue = 1f,
            targetValue = 0.35f,
            animationSpec = infiniteRepeatable(tween(800), RepeatMode.Reverse),
            label = "pulse",
        )
        modifier = modifier.graphicsLayer { this.alpha = alpha }
    }
    Canvas(modifier) {
        val r = size.minDimension / 2
        when (state) {
            StepStatus.Pending -> drawCircle(pending, r - 1.dp.toPx(), style = Stroke(1.5.dp.toPx()))
            StepStatus.Active -> drawCircle(active, r)
            StepStatus.Done -> {
                drawCircle(done, r)
                line(mark, 0.28f, 0.53f, 0.44f, 0.68f)
                line(mark, 0.44f, 0.68f, 0.73f, 0.36f)
            }
            StepStatus.Failed -> {
                drawCircle(failed, r)
                line(mark, 0.34f, 0.34f, 0.66f, 0.66f)
                line(mark, 0.66f, 0.34f, 0.34f, 0.66f)
            }
        }
    }
}

/** A stroke between two points given as fractions of the canvas. */
private fun DrawScope.line(color: Color, x1: Float, y1: Float, x2: Float, y2: Float) = drawLine(
    color,
    Offset(size.width * x1, size.height * y1),
    Offset(size.width * x2, size.height * y2),
    strokeWidth = 2.dp.toPx(),
    cap = StrokeCap.Round,
)

/**
 * Every stage of the transfer, as on the web page, with the verification code
 * under the key exchange that produced it.
 */
@Composable
fun StepList(t: TransferUi, animate: Boolean) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        for (step in Step.entries) {
            val state = StepText.state(step, t)
            StepRow(state, StepText.title(step, t, state), StepText.detail(step, t, state), animate)
            if (step == Step.Keys && t.verifyCode.isNotEmpty() && t.status != Status.Failed) {
                VerifyBlock(t.verifyCode, Modifier.padding(start = 28.dp), hint = true)
            }
        }
    }
}

/** The status list's wording, separate from its layout so it can be tested. */
object StepText {
    fun state(step: Step, t: TransferUi): StepStatus = when {
        step < t.step -> StepStatus.Done
        step > t.step -> StepStatus.Pending
        t.status == Status.Failed -> StepStatus.Failed
        else -> StepStatus.Active
    }

    fun title(step: Step, t: TransferUi, state: StepStatus): String {
        val send = t.kind == Kind.Send
        val done = state == StepStatus.Done
        return when (step) {
            Step.Server -> if (done) "Connected to the server" else "Connecting to the server"
            Step.Peer ->
                if (send) (if (done) "Receiver joined" else "Waiting for the receiver")
                else (if (done) "Joined the sender" else "Joining the sender")
            Step.Keys -> if (done) "Encryption keys exchanged" else "Exchanging encryption keys"
            Step.Route -> when {
                !done -> "Establishing a connection"
                t.relayed -> "Connected through a relay"
                else -> "Connected directly"
            }
            Step.Data -> when {
                t.isFinishing -> if (send) "Waiting for the receiver to verify" else "Verifying and saving"
                else -> if (send) "Sending" else "Receiving"
            }
        }
    }

    fun detail(step: Step, t: TransferUi, state: StepStatus): String = when (step) {
        Step.Server, Step.Keys, Step.Data -> ""
        Step.Peer -> when {
            state == StepStatus.Done -> peer(t.peerType)
            state != StepStatus.Active || t.kind != Kind.Receive -> ""
            t.signaling == "sender-reconnecting" -> "The sender is reconnecting."
            t.signaling == "waiting-for-sender" -> "Waiting for the sender to come back online."
            else -> ""
        }
        Step.Route -> when (state) {
            StepStatus.Done -> method(t.method)
            StepStatus.Active, StepStatus.Failed -> attempts(t.attempts)
            StepStatus.Pending -> ""
        }
    }

    fun peer(type: String): String = when (type) {
        "browser" -> "Using a web browser"
        "cli" -> "Using an SP2P app or the command line"
        else -> ""
    }

    fun method(m: String): String = when (m) {
        "tcp" -> "TCP"
        "webrtc" -> "WebRTC"
        else -> ""
    }

    /** "Trying TCP and WebRTC" or "TCP failed · Trying WebRTC". */
    fun attempts(a: Map<String, String>): String {
        val methods = listOf("tcp", "webrtc")
        val failed = methods.filter { a[it] == "failed" }.map { "${method(it)} failed" }
        val trying = methods.filter { a[it] == "trying" }.map(::method)
        val connected = methods.filter { a[it] == "connected" }.map { "${method(it)} connected" }
        val now = if (trying.isEmpty()) emptyList() else listOf("Trying " + trying.joinToString(" and "))
        return (failed + now + connected).joinToString(" · ")
    }
}

private const val TABULAR = "tnum"

/** Percent, time left, bar, bytes and speed. */
@Composable
fun TransferProgress(t: TransferUi) {
    val dim = MaterialTheme.colorScheme.onSurfaceVariant
    val small = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = TABULAR)
    Column(Modifier.semantics(mergeDescendants = true) {}, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        val total = t.total
        val bar = Modifier.fillMaxWidth().height(8.dp)
        val track = MaterialTheme.colorScheme.surfaceVariant
        if (total > 0) {
            val pct = percent(t.done, total)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(
                    "$pct%",
                    style = MaterialTheme.typography.titleLarge.copy(fontFeatureSettings = TABULAR),
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f).alignByBaseline(),
                )
                t.secondsLeft?.let {
                    Text(
                        "${formatDuration(it * 1000)} left", style = small, color = dim,
                        maxLines = 1, softWrap = false, modifier = Modifier.alignByBaseline(),
                    )
                }
            }
            LinearProgressIndicator(
                progress = { (t.done.toFloat() / total).coerceIn(0f, 1f) },
                modifier = bar,
                trackColor = track,
                strokeCap = StrokeCap.Round,
                gapSize = 0.dp,
                drawStopIndicator = {},
            )
        } else {
            LinearProgressIndicator(bar, trackColor = track)
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(
                if (total > 0) "${formatSize(t.done)} of ${formatSize(total)}" else formatSize(t.done),
                style = small,
                color = dim,
                // The speed is measured first; with large fonts this side wraps instead.
                modifier = Modifier.weight(1f),
            )
            val speed = t.rate.bytesPerSecond
            if (speed != null && !t.isFinishing) {
                Text(formatSpeed(speed), style = small, color = dim, maxLines = 1, softWrap = false)
            }
        }
    }
}

/** What a finished transfer moved, how fast and over which connection. */
@Composable
fun TransferSummary(t: TransferUi) {
    val rows = buildList {
        val size = if (t.done > 0) t.done else t.size
        val what = describe(size, t.isFolder, t.fileCount)
        if (what.isNotEmpty()) add("Size" to what)
        if (t.durationMs > 0) add("Time" to formatDuration(t.durationMs))
        t.averageSpeed?.let { add("Average speed" to formatSpeed(it)) }
        val method = StepText.method(t.method)
        if (method.isNotEmpty()) add("Connection" to "${if (t.relayed) "Relayed" else "Direct"} · $method")
    }
    if (rows.isEmpty()) return
    Column(
        Modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.medium)
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        for ((label, value) in rows) {
            Row(
                Modifier.fillMaxWidth().semantics(mergeDescendants = true) {},
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    label,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    value,
                    style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = TABULAR),
                    textAlign = TextAlign.End,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}
