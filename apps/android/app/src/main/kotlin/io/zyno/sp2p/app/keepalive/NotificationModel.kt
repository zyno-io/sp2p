// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.keepalive

import io.zyno.sp2p.app.state.Kind
import io.zyno.sp2p.app.state.Status
import io.zyno.sp2p.app.state.TransferUi
import io.zyno.sp2p.app.ui.formatSize
import io.zyno.sp2p.app.ui.percent

/** What the progress notification shows for a transfer; [max] is 0 when indeterminate. */
data class NotificationModel(val title: String, val text: String, val progress: Int, val max: Int) {
    companion object {
        fun of(t: TransferUi): NotificationModel {
            val verb = if (t.kind == Kind.Send) "Sending" else "Receiving"
            val title = if (t.name.isNotEmpty()) "$verb ${t.name}" else verb
            val total = if (t.total > 0) t.total else t.size
            return when {
                t.status == Status.Approval -> NotificationModel(title, "Waiting for your approval", 0, 0)
                t.status == Status.Relay -> NotificationModel(title, "Choose whether to use the relay", 0, 0)
                t.status == Status.Transferring && total > 0 -> {
                    val pct = percent(t.done, total)
                    NotificationModel(title, "${formatSize(t.done)} of ${formatSize(total)} · $pct%", pct, 100)
                }
                t.status == Status.Transferring -> NotificationModel(title, formatSize(t.done), 0, 0)
                else -> NotificationModel(title, "Connecting…", 0, 0)
            }
        }
    }
}

/**
 * Leading-edge rate limit for notification updates: a different [key] (the
 * transfer status) posts at once, otherwise at most one post per [minIntervalMs].
 */
class NotificationThrottle(private val minIntervalMs: Long = 1_000) {
    private var lastAt = Long.MIN_VALUE
    private var lastKey: Any? = null

    fun shouldPost(nowMs: Long, key: Any?): Boolean {
        if (lastAt != Long.MIN_VALUE && key == lastKey && nowMs - lastAt < minIntervalMs) return false
        lastAt = nowMs
        lastKey = key
        return true
    }
}
