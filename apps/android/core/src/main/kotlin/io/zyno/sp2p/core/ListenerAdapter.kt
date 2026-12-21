// SPDX-License-Identifier: MIT

package io.zyno.sp2p.core

import io.zyno.sp2p.core.appcore.Listener

/**
 * Maps the core's [Listener] callbacks (one goroutine, in order) to [Sp2pEvent]s.
 * Pure Kotlin over the Listener interface, so it is unit-testable on the JVM
 * without loading the native library.
 */
internal class ListenerAdapter(private val sink: (Sp2pEvent) -> Unit) : Listener {
    override fun onPhase(phase: String) = sink(Sp2pEvent.Phase(phase))

    override fun onLink(shareURL: String, code: String) = sink(Sp2pEvent.LinkReady(shareURL, code))

    override fun onLinkExpiry(expiresAtMs: Long) = sink(Sp2pEvent.LinkExpiry(expiresAtMs))

    override fun onSignaling(state: String) = sink(Sp2pEvent.Signaling(state))

    override fun onPeer(clientType: String) = sink(Sp2pEvent.Peer(clientType))

    override fun onVerifyCode(code: String) = sink(Sp2pEvent.VerifyCode(code))

    override fun onConnection(method: String, state: String, relayed: Boolean, detail: String) =
        sink(Sp2pEvent.Connection(method, state, relayed, detail))

    override fun onMetadata(name: String, size: Long, isFolder: Boolean, fileCount: Long) =
        sink(Sp2pEvent.Metadata(name, size, isFolder, fileCount))

    override fun onApprovalNeeded(name: String, size: Long, isFolder: Boolean, fileCount: Long) =
        sink(Sp2pEvent.ApprovalNeeded(name, size, isFolder, fileCount))

    override fun onProgress(done: Long, total: Long) = sink(Sp2pEvent.Progress(done, total))

    override fun onRelayPrompt() = sink(Sp2pEvent.RelayPrompt)

    override fun onRelayPromptClosed() = sink(Sp2pEvent.RelayPromptClosed)

    override fun onRearm(reason: String, attempt: Long, max: Long) = sink(Sp2pEvent.Rearm(reason, attempt, max))

    override fun onUpdateAvailable(latestVersion: String) = sink(Sp2pEvent.UpdateAvailable(latestVersion))

    override fun onComplete(totalBytes: Long, durationMs: Long, savedPath: String) =
        sink(Sp2pEvent.Complete(totalBytes, durationMs, savedPath))

    override fun onError(code: String, message: String, detail: String) = sink(Sp2pEvent.Failed(code, message, detail))
}
