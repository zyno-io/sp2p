// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.state

import io.zyno.sp2p.core.Sp2pEvent

/**
 * Folds one core event into the transfer state. Mirrors the desktop service:
 * phases are not linear, so the UI is driven by the other events.
 * [nowMs] is from a monotonic clock and only feeds the speed.
 */
fun TransferUi.reduce(e: Sp2pEvent, nowMs: Long): TransferUi {
    if (status == Status.Done || status == Status.Failed || status == Status.Cancelled) return this
    return when (e) {
        is Sp2pEvent.Phase -> copy(started = true).enter(e.phase)
        is Sp2pEvent.UpdateAvailable -> this
        is Sp2pEvent.LinkReady -> copy(
            shareUrl = e.shareUrl,
            status = if (status == Status.Preparing || status == Status.Waiting) Status.Waiting else status,
        ).advance(Step.Peer)
        is Sp2pEvent.LinkExpiry -> copy(expiresMs = e.expiresAtMs)
        is Sp2pEvent.Signaling -> copy(signaling = if (e.state == "reconnected") "" else e.state)
        is Sp2pEvent.Peer -> copy(
            peerType = e.clientType,
            rearm = null,
            status = if (status == Status.Waiting || status == Status.Preparing) Status.Connecting else status,
        ).advance(Step.Keys)
        is Sp2pEvent.VerifyCode -> copy(verifyCode = e.code).advance(Step.Route)
        is Sp2pEvent.Connection ->
            if (e.state == "selected") copy(method = e.method, relayed = e.relayed)
            else copy(attempts = attempts + (e.method to e.state))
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
        is Sp2pEvent.Progress -> copy(
            status = Status.Transferring,
            done = e.done,
            total = e.total,
            approval = null,
            rate = rate.add(e.done, nowMs),
        ).advance(Step.Data)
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
            step = Step.Peer,
            attempts = emptyMap(),
            rate = TransferRate(),
        )
        is Sp2pEvent.Complete -> copy(
            status = Status.Done,
            savedPath = e.savedPath,
            durationMs = e.durationMs,
            done = e.totalBytes,
            total = if (total > 0) total else e.totalBytes,
        )
        is Sp2pEvent.Failed ->
            if (e.code == "cancelled") copy(status = Status.Cancelled, errorMessage = "", errorDetail = "")
            else copy(status = Status.Failed, errorMessage = e.message, errorDetail = e.detail)
    }
}

private fun TransferUi.advance(to: Step): TransferUi = if (to > step) copy(step = to) else this

private fun TransferUi.enter(phase: String): TransferUi = when (phase) {
    "registered", "peer_joined" -> advance(Step.Peer)
    // A receiver reports this once it reaches the server, before it has joined
    // the sender's session; the peer event moves it on.
    "key_exchange" -> advance(if (kind == Kind.Send) Step.Keys else Step.Peer)
    "p2p_connecting" -> advance(Step.Route)
    "p2p_connected", "awaiting_approval", "transferring" -> advance(Step.Data)
    else -> this
}
