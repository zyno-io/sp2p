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
    val saveTo: String = SAVE_TO,
    val errorMessage: String = "",
    val errorDetail: String = "",
)

enum class Kind { Send, Receive }

enum class Status { Preparing, Waiting, Connecting, Approval, Relay, Transferring, Done, Failed, Cancelled }

data class ApprovalUi(val name: String, val size: Long, val isFolder: Boolean, val fileCount: Long)

data class RearmUi(val attempt: Long, val max: Long)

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
    val durationMs: Long = 0,
    val errorMessage: String = "",
    val errorDetail: String = "",
) {
    /** Only while connecting or moving data; a link that merely waits does not hold the screen on. */
    val keepScreenOn: Boolean
        get() = status == Status.Connecting || status == Status.Approval ||
            status == Status.Relay || status == Status.Transferring
}

val UiState.keepScreenOn: Boolean get() = this is UiState.Transfer && transfer.keepScreenOn

/** Shown on receive cards. MediaStore export is a later slice. */
const val SAVE_TO = "App storage › Received"

data class AppInfo(val version: String, val server: String)
