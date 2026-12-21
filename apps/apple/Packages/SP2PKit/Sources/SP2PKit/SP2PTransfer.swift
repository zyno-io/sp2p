// SPDX-License-Identifier: MIT

@preconcurrency import Appcore
import Foundation

/// A running send or receive. Consume `events` once; the stream finishes after
/// `.complete` or `.error`.
public final class SP2PTransfer: @unchecked Sendable {
    public let events: AsyncStream<SP2PEvent>
    private let core: AppcoreTransfer
    private let listener: EventListener
    private let release: [() -> Void]

    init(
        events: AsyncStream<SP2PEvent>, listener: EventListener,
        start: (EventListener) throws -> AppcoreTransfer, release: [() -> Void] = []
    ) throws {
        self.events = events
        self.listener = listener
        self.release = release
        do {
            self.core = try start(listener)
        } catch {
            release.forEach { $0() }
            throw SP2PError(error)
        }
    }

    deinit { release.forEach { $0() } }

    /// Stops the transfer; the stream then ends with a `cancelled` error. Idempotent.
    public func cancel() { core.cancel() }
    /// Answers `.relayPrompt`.
    public func answerRelay(_ allow: Bool) { core.answerRelay(allow) }
    /// Answers `.approvalNeeded`.
    public func approve(_ allow: Bool) { core.approve(allow) }
}

/// Turns the core's serialized Listener callbacks into stream events.
final class EventListener: NSObject, AppcoreListenerProtocol, @unchecked Sendable {
    let stream: AsyncStream<SP2PEvent>
    private let continuation: AsyncStream<SP2PEvent>.Continuation
    private let onFinish: () -> Void
    // Progress arrives on one goroutine at ~10 Hz already; this guards the
    // stream against a faster core.
    private var lastProgress = Date.distantPast
    private let minProgressInterval: TimeInterval = 0.1

    init(onFinish: @escaping () -> Void = {}) {
        var c: AsyncStream<SP2PEvent>.Continuation!
        stream = AsyncStream(bufferingPolicy: .unbounded) { c = $0 }
        continuation = c
        self.onFinish = onFinish
    }

    private func yield(_ e: SP2PEvent) { continuation.yield(e) }
    private func finish(_ e: SP2PEvent) {
        continuation.yield(e)
        continuation.finish()
        onFinish()
    }

    func onPhase(_ phase: String?) { yield(.phase(phase ?? "")) }
    func onLink(_ shareURL: String?, code: String?) { yield(.link(shareURL: shareURL ?? "", code: code ?? "")) }
    func onLinkExpiry(_ expiresAtMs: Int64) {
        yield(.linkExpiry(Date(timeIntervalSince1970: TimeInterval(expiresAtMs) / 1000)))
    }
    func onSignaling(_ state: String?) { yield(.signaling(state ?? "")) }
    func onPeer(_ clientType: String?) { yield(.peer(clientType ?? "")) }
    func onVerifyCode(_ code: String?) { yield(.verifyCode(code ?? "")) }
    func onConnection(_ method: String?, state: String?, relayed: Bool, detail: String?) {
        yield(.connection(method: method ?? "", state: state ?? "", relayed: relayed, detail: detail ?? ""))
    }
    func onMetadata(_ name: String?, size: Int64, isFolder: Bool, fileCount: Int64) {
        yield(.metadata(.init(name: name ?? "", size: size, isFolder: isFolder, fileCount: fileCount)))
    }
    func onApprovalNeeded(_ name: String?, size: Int64, isFolder: Bool, fileCount: Int64) {
        yield(.approvalNeeded(.init(name: name ?? "", size: size, isFolder: isFolder, fileCount: fileCount)))
    }
    func onProgress(_ done: Int64, total: Int64) {
        let now = Date()
        guard now.timeIntervalSince(lastProgress) >= minProgressInterval || (total > 0 && done >= total) else { return }
        lastProgress = now
        yield(.progress(done: done, total: total))
    }
    func onRelayPrompt() { yield(.relayPrompt) }
    func onRelayPromptClosed() { yield(.relayPromptClosed) }
    func onRearm(_ reason: String?, attempt: Int64, max: Int64) {
        yield(.rearm(reason: reason ?? "", attempt: Int(attempt), max: Int(max)))
    }
    func onUpdateAvailable(_ latestVersion: String?) { yield(.updateAvailable(latestVersion ?? "")) }
    func onComplete(_ totalBytes: Int64, durationMs: Int64, savedPath: String?) {
        finish(.complete(.init(totalBytes: totalBytes, durationMs: durationMs, savedPath: savedPath ?? "")))
    }
    func onError(_ code: String?, message: String?, detail: String?) {
        let c = (code?.isEmpty ?? true) ? "internal" : code!
        finish(.error(SP2PError(code: c, message: message, detail: detail ?? "")))
    }
}
