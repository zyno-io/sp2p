// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.state

/** What the screen shows. One thing at a time on a phone: home, a link being reviewed, or a transfer. */
sealed interface UiState {
    /** [receiveError] shows under the receive field; [notice] is a general banner. */
    data class Home(val receiveError: String = "", val notice: String = "") : UiState

    data class Link(val link: LinkUi) : UiState

    data class Transfer(val transfer: TransferUi) : UiState
}

enum class LinkStatus { Loading, Ready, Unavailable, Invalid }

/** A link being reviewed before it is accepted. Never carries the code. */
data class LinkUi(
    val status: LinkStatus,
    val host: String,
    val defaultServer: Boolean = true,
    val postQuantum: Boolean = true,
    val name: String = "",
    val size: Long = 0,
    val isFolder: Boolean = false,
    val fileCount: Long = 0,
    val saveTo: String = SAVE_TO_DOWNLOADS,
    val errorMessage: String = "",
    val errorDetail: String = "",
)

enum class Kind { Send, Receive }

enum class Status {
    Preparing, Waiting, Connecting, Approval, Relay, Transferring, Done, Failed, Cancelled;

    val terminal: Boolean get() = this == Done || this == Failed || this == Cancelled
}

data class ApprovalUi(val name: String, val size: Long, val isFolder: Boolean, val fileCount: Long)

data class RearmUi(val attempt: Long, val max: Long)

/** The stages every transfer goes through, in order. */
enum class Step { Server, Peer, Keys, Route, Data }

data class RateSample(val atMs: Long, val bytes: Long)

/**
 * Current speed over the last few seconds of progress events, so it follows
 * changes without jumping on every event. Times are from a monotonic clock.
 */
data class TransferRate(val bytesPerSecond: Double? = null, val samples: List<RateSample> = emptyList()) {
    fun add(bytes: Long, nowMs: Long): TransferRate {
        val all = samples + RateSample(nowMs, bytes)
        // Keep one sample at or before the window's start, so the span covers it.
        var from = 0
        while (all.size - from > 2 && nowMs - all[from + 1].atMs >= WINDOW_MS) from++
        val kept = all.drop(from)
        val span = nowMs - kept.first().atMs
        if (span < MINIMUM_SPAN_MS) return copy(samples = kept)
        return TransferRate(((bytes - kept.first().bytes) * 1000.0 / span).coerceAtLeast(0.0), kept)
    }

    private companion object {
        const val WINDOW_MS = 5_000L
        const val MINIMUM_SPAN_MS = 500L
    }
}

data class TransferUi(
    val kind: Kind,
    val status: Status,
    val name: String = "",
    val size: Long = -1,
    val isFolder: Boolean = false,
    val fileCount: Long = 0,
    val shareUrl: String = "",
    val expiresMs: Long = 0,
    val signaling: String = "",
    val verifyCode: String = "",
    val method: String = "",
    val relayed: Boolean = false,
    val peerType: String = "",
    val done: Long = 0,
    val total: Long = 0,
    val approval: ApprovalUi? = null,
    val rearm: RearmUi? = null,
    val savedPath: String = "",
    /** Receive, single file: the MediaStore content URI, its display location ("Downloads") and MIME type. */
    val savedUri: String = "",
    val savedWhere: String = "",
    val savedMime: String = "",
    /** Receive, folder: the copy to a user-picked tree. */
    val export: ExportUi = ExportUi.None,
    val durationMs: Long = 0,
    val errorMessage: String = "",
    val errorDetail: String = "",
    /** False while files are still being opened or created, before the core has done anything. */
    val started: Boolean = true,
    /** The stage in progress; earlier ones are done. */
    val step: Step = Step.Server,
    /** Each connection method's latest state ("trying", "connected", "failed", "skipped"). */
    val attempts: Map<String, String> = emptyMap(),
    val rate: TransferRate = TransferRate(),
) {
    /** Everything is sent; the receiver is checking it (or this device is checking and saving what it received). */
    val isFinishing: Boolean
        get() = status == Status.Transferring && total > 0 && done >= total

    /** Seconds left at the current speed; null when unknown. */
    val secondsLeft: Long?
        get() {
            val speed = rate.bytesPerSecond ?: return null
            if (total <= done || speed < 1) return null
            val s = kotlin.math.ceil((total - done) / speed)
            return if (s < 360_000) s.toLong() else null // 100 hours: not a useful estimate
        }

    /** Average speed of a finished transfer in bytes per second. */
    val averageSpeed: Double?
        get() = if (durationMs > 0 && done > 0) done / (durationMs / 1000.0) else null

    /** Only while connecting or moving data; a link that merely waits does not hold the screen on. */
    val keepScreenOn: Boolean
        get() = holdKeepAlive

    /**
     * Whether a user-initiated job or foreground service must run: only while
     * connecting, waiting on the user's approval or relay choice, or moving
     * data. Never while preparing or just waiting for a receiver, and never
     * after a terminal state.
     *
     * Known limitation: nothing is held while a sender waits for a receiver
     * (the plan relies on link resume). On API 31+ the job or foreground
     * service can't be started from the background, so when a receiver joins
     * (Connecting) while the app is backgrounded, the transfer runs unprotected.
     */
    val holdKeepAlive: Boolean
        get() = status == Status.Connecting || status == Status.Approval ||
            status == Status.Relay || status == Status.Transferring
}

/** Copy of a received folder to a user-picked tree. */
sealed interface ExportUi {
    data object None : ExportUi

    data class Copying(val done: Long, val total: Long) : ExportUi

    data class Done(val where: String) : ExportUi

    data class Failed(val message: String) : ExportUi
}

val UiState.keepScreenOn: Boolean get() = this is UiState.Transfer && transfer.keepScreenOn

/** Shown on receive cards: a single file goes to MediaStore Downloads, anything else to app storage. */
const val SAVE_TO_DOWNLOADS = "Downloads"
const val SAVE_TO_UNKNOWN = "App storage › Received"
const val SAVE_TO_APP = "App storage › Received (export afterwards)"

data class AppInfo(val version: String, val server: String)
