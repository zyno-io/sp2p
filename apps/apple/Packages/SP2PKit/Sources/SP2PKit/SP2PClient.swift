// SPDX-License-Identifier: MIT

@preconcurrency import Appcore
import Foundation

/// Entry point: preview fetches and transfers against one server configuration.
public struct SP2PClient: Sendable {
    public var configuration: SP2PConfiguration

    public init(configuration: SP2PConfiguration = .init()) {
        self.configuration = configuration
    }

    /// The core module version.
    public static var coreVersion: String { AppcoreCoreVersion() }

    /// True if `candidate` is a newer release than `current`.
    public static func isNewer(_ candidate: String, than current: String) -> Bool {
        AppcoreIsNewerVersion(current, candidate)
    }

    /// Fetches and decrypts the sender's preview (20 s timeout). Cancelling the
    /// calling task aborts the fetch and throws a `cancelled` error. A
    /// `sender_offline` / `preview_unavailable` failure is soft (see
    /// `SP2PError.isSoftPreviewFailure`); `preview_invalid` means a wrong code.
    public func fetchPreview(link: SP2PLink) async throws -> SP2PPreview {
        let fetch = AppcoreNewPreviewFetch(configuration.makeOptions(), link.raw)!
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<SP2PPreview, Error>) in
                DispatchQueue.global(qos: .userInitiated).async {
                    do {
                        cont.resume(returning: SP2PPreview(raw: try fetch.run()))
                    } catch {
                        cont.resume(throwing: SP2PError(error))
                    }
                }
            }
        } onCancel: {
            fetch.cancel()
        }
    }

    /// Starts receiving into `outputDir` (created if missing). Pass the preview
    /// the user accepted so the transfer starts without a second prompt; omit
    /// it and the core asks via `.approvalNeeded`. `maxBytes` caps the receive
    /// (required for streaming senders, whose size is unknown).
    public func startReceive(
        link: SP2PLink, approvedPreview: SP2PPreview?, outputDir: URL, maxBytes: Int64 = 0
    ) throws -> SP2PTransfer {
        do {
            try FileManager.default.createDirectory(at: outputDir, withIntermediateDirectories: true)
        } catch {
            throw SP2PError(code: "invalid_request", message: "That folder can't be used.", detail: error.localizedDescription)
        }
        let req = AppcoreNewReceiveRequest()!
        req.outputDir = outputDir.path
        req.maxBytes = maxBytes
        if let p = approvedPreview { req.setApprovedPreview(p.raw) }
        let opts = configuration.makeOptions()
        let listener = EventListener()
        return try SP2PTransfer(events: listener.stream, listener: listener) { l in
            var err: NSError?
            guard let t = AppcoreStartReceive(opts, link.raw, req, l, &err) else {
                throw err.map { SP2PError($0) } ?? SP2PError(code: "internal")
            }
            return t
        }
    }

    /// Starts sending files or folders. Security-scoped URLs (document picker)
    /// are accessed until the transfer ends. The link arrives as `.link`.
    public func startSend(urls: [URL], name: String? = nil) throws -> SP2PTransfer {
        let req = AppcoreNewSendRequest()!
        var releases: [() -> Void] = []
        for url in urls {
            if url.startAccessingSecurityScopedResource() {
                releases.append { url.stopAccessingSecurityScopedResource() }
            }
            req.addPath(url.path)
        }
        if let name { req.setName(name) }
        let opts = configuration.makeOptions()
        // Scope access ends when the stream finishes (or the transfer is released).
        let box = ReleaseBox(releases)
        let listener = EventListener(onFinish: { box.run() })
        return try SP2PTransfer(events: listener.stream, listener: listener, start: { l in
            var err: NSError?
            guard let t = AppcoreStartSend(opts, req, l, &err) else {
                throw err.map { SP2PError($0) } ?? SP2PError(code: "internal")
            }
            return t
        }, release: [{ box.run() }])
    }
}

private final class ReleaseBox: @unchecked Sendable {
    private let lock = NSLock()
    private var fns: [() -> Void]
    init(_ fns: [() -> Void]) { self.fns = fns }
    func run() {
        lock.lock()
        let f = fns
        fns = []
        lock.unlock()
        f.forEach { $0() }
    }
}
