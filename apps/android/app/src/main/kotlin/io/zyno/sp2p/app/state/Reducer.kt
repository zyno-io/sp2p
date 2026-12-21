// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.state

import io.zyno.sp2p.core.Sp2pEvent

/**
 * Folds one core event into the transfer state. Mirrors the desktop service:
 * phases are not linear, so the UI is driven by the other events.
 */
fun TransferUi.reduce(e: Sp2pEvent): TransferUi {
    if (status == Status.Done || status == Status.Failed || status == Status.Cancelled) return this
    return when (e) {
        is Sp2pEvent.Phase, is Sp2pEvent.UpdateAvailable -> this
        is Sp2pEvent.LinkReady -> copy(
            shareUrl = e.shareUrl,
            status = if (status == Status.Preparing || status == Status.Waiting) Status.Waiting else status,
        )
        is Sp2pEvent.LinkExpiry -> copy(expiresMs = e.expiresAtMs)
        is Sp2pEvent.Signaling -> copy(signaling = if (e.state == "reconnected") "" else e.state)
        is Sp2pEvent.Peer -> copy(
            peerType = e.clientType,
            rearm = null,
            status = if (status == Status.Waiting || status == Status.Preparing) Status.Connecting else status,
        )
        is Sp2pEvent.VerifyCode -> copy(verifyCode = e.code)
        is Sp2pEvent.Connection ->
            if (e.state == "selected") copy(method = e.method, relayed = e.relayed) else this
        is Sp2pEvent.Metadata -> copy(
            name = e.name.ifEmpty { name },
            size = e.size,
            isFolder = e.isFolder,
            fileCount = e.fileCount,
        )
        is Sp2pEvent.ApprovalNeeded -> copy(
            status = Status.Approval,
            approval = ApprovalUi(e.name, e.size, e.isFolder, e.fileCount),
        )
        is Sp2pEvent.Progress -> copy(status = Status.Transferring, done = e.done, total = e.total, approval = null)
        is Sp2pEvent.RelayPrompt -> copy(status = Status.Relay)
        is Sp2pEvent.RelayPromptClosed ->
            if (status == Status.Relay) copy(status = Status.Connecting) else this
        is Sp2pEvent.Rearm -> copy(
            status = Status.Waiting,
            rearm = RearmUi(e.attempt, e.max),
            peerType = "",
            verifyCode = "",
            method = "",
            relayed = false,
        )
        is Sp2pEvent.Complete -> copy(
            status = Status.Done,
            savedPath = e.savedPath,
            durationMs = e.durationMs,
            done = if (total > 0) total else e.totalBytes,
            total = if (total > 0) total else e.totalBytes,
        )
        is Sp2pEvent.Failed ->
            if (e.code == "cancelled") copy(status = Status.Cancelled, errorMessage = "", errorDetail = "")
            else copy(status = Status.Failed, errorMessage = e.message, errorDetail = e.detail)
    }
}
