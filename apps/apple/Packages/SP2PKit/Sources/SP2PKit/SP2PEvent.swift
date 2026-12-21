// SPDX-License-Identifier: MIT

import Foundation

public struct SP2PMetadata: Equatable, Sendable {
    public var name: String
    /// -1 when the sender is streaming and the size is unknown.
    public var size: Int64
    public var isFolder: Bool
    public var fileCount: Int64

    public init(name: String, size: Int64, isFolder: Bool, fileCount: Int64) {
        self.name = name
        self.size = size
        self.isFolder = isFolder
        self.fileCount = fileCount
    }
}

public struct SP2PCompletion: Equatable, Sendable {
    public var totalBytes: Int64
    public var durationMs: Int64
    /// Absolute path of the saved file or folder (receive); empty for a send.
    public var savedPath: String
}

/// Events from a running transfer, in order. `complete` or `error` is last.
/// Drive the UI from these (not from `phase`, which is for diagnostics).
public enum SP2PEvent: Equatable, Sendable {
    case phase(String)
    case link(shareURL: String, code: String)
    case linkExpiry(Date)
    case signaling(String)
    case peer(String)
    case verifyCode(String)
    case connection(method: String, state: String, relayed: Bool, detail: String)
    case metadata(SP2PMetadata)
    case approvalNeeded(SP2PMetadata)
    case progress(done: Int64, total: Int64)
    case relayPrompt
    case relayPromptClosed
    case rearm(reason: String, attempt: Int, max: Int)
    case updateAvailable(String)
    case complete(SP2PCompletion)
    case error(SP2PError)
}
