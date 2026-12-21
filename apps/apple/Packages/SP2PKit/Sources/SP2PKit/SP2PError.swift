// SPDX-License-Identifier: MIT

@preconcurrency import Appcore
import Foundation

/// An error from the sp2p core. `message` is a user-facing sentence that can
/// be shown as is; `detail` is the technical cause, for a collapsed "Details"
/// disclosure or logs (never the main message). Neither contains the seed.
public struct SP2PError: Error, LocalizedError, Equatable, Sendable {
    /// Stable code: `invalid_link`, `sender_offline`, `wrong_code`, `link_expired`, `cancelled`, …
    public let code: String
    public let message: String
    public let detail: String

    public init(code: String, message: String? = nil, detail: String = "") {
        self.code = code
        self.message = message.flatMap { $0.isEmpty ? nil : $0 } ?? AppcoreMessage(code)
        self.detail = detail
    }

    public var errorDescription: String? { message }
    public var isCancelled: Bool { code == "cancelled" }

    /// Codes where the preview could not be fetched but the sender may still
    /// be reachable, so the user can still accept.
    public var isSoftPreviewFailure: Bool { code == "sender_offline" || code == "preview_unavailable" }

    init(_ error: Error) {
        if let e = error as? SP2PError {
            self = e
            return
        }
        let ns = error as NSError
        var code = AppcoreErrorCode(ns)
        if code.isEmpty { code = "internal" }
        self.init(code: code, message: ns.localizedDescription, detail: AppcoreErrorDetail(ns))
    }
}
