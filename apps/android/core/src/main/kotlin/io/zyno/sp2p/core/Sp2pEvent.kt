// SPDX-License-Identifier: MIT

package io.zyno.sp2p.core

/** An error from the core. [message] is user-facing; [detail] is the technical cause (never the main message). */
class Sp2pException(
    val code: String,
    override val message: String,
    val detail: String = "",
) : Exception(message)

/** Events of one transfer, in the order the core delivered them. [Complete] or [Failed] is last. */
sealed interface Sp2pEvent {
    /** Diagnostics only: phases are not linear, drive the UI from the other events. */
    data class Phase(val phase: String) : Sp2pEvent

    /** Send: the share link, after registration (and again, unchanged, after a re-arm). */
    data class LinkReady(val shareUrl: String, val code: String) : Sp2pEvent

    /** Send: when the link expires, Unix ms on the device clock. */
    data class LinkExpiry(val expiresAtMs: Long) : Sp2pEvent

    data class Signaling(val state: String) : Sp2pEvent

    data class Peer(val clientType: String) : Sp2pEvent

    data class VerifyCode(val code: String) : Sp2pEvent

    /** [method] is `tcp` or `webrtc`; [state] is trying, connected, failed, skipped or selected. */
    data class Connection(val method: String, val state: String, val relayed: Boolean, val detail: String) : Sp2pEvent

    data class Metadata(val name: String, val size: Long, val isFolder: Boolean, val fileCount: Long) : Sp2pEvent

    /** Receive: the user must answer through [Sp2pTransfer.approve]. [size] is -1 when unknown. */
    data class ApprovalNeeded(val name: String, val size: Long, val isFolder: Boolean, val fileCount: Long) : Sp2pEvent

    data class Progress(val done: Long, val total: Long) : Sp2pEvent

    /** The user must answer through [Sp2pTransfer.answerRelay]. */
    data object RelayPrompt : Sp2pEvent

    /** A pending relay prompt was withdrawn unanswered. */
    data object RelayPromptClosed : Sp2pEvent

    data class Rearm(val reason: String, val attempt: Long, val max: Long) : Sp2pEvent

    data class UpdateAvailable(val latestVersion: String) : Sp2pEvent

    data class Complete(val totalBytes: Long, val durationMs: Long, val savedPath: String) : Sp2pEvent

    data class Failed(val code: String, val message: String, val detail: String) : Sp2pEvent
}
