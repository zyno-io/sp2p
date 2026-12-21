// SPDX-License-Identifier: MIT

import Foundation
import SP2PKit

/// A user-facing failure: the sentence to show, plus the technical cause for a
/// collapsed "Details" disclosure.
struct ErrorInfo: Equatable {
    var code: String
    var message: String
    var detail: String

    init(code: String, message: String, detail: String = "") {
        self.code = code
        self.message = message
        self.detail = detail
    }

    init(_ e: SP2PError) {
        self.init(code: e.code, message: e.message, detail: e.detail)
    }
}

/// An incoming link before the user accepts it.
struct LinkState: Equatable {
    enum Status: Equatable { case loading, ready, unavailable, failed }
    var status: Status
    var host: String
    var defaultServer: Bool
    var postQuantum: Bool
    var name = ""
    var size: Int64 = 0
    var isFolder = false
    var fileCount: Int64 = 0
    var error: ErrorInfo?
}

/// A send or receive from preparation to completion (mirrors the desktop's states).
struct TransferState: Equatable {
    enum Kind: Equatable { case send, receive }
    enum Status: Equatable {
        case preparing, waiting, connecting, approval, relay, transferring, done, failed, cancelled
    }
    struct Rearm: Equatable {
        var attempt: Int
        var max: Int
    }

    var kind: Kind
    var status: Status
    var name = ""
    var size: Int64 = 0
    var isFolder = false
    var fileCount: Int64 = 0
    var shareURL = ""
    var expiresAt: Date?
    var verifyCode = ""
    var method = ""
    var relayed = false
    var peerType = ""
    var done: Int64 = 0
    var total: Int64 = 0
    var approval: SP2PMetadata?
    var rearm: Rearm?
    var signaling = ""
    var savedPath = ""
    var durationMs: Int64 = 0
    var error: ErrorInfo?
    var host = ""
    /// Photos copied so far while a photo send is preparing (of `fileCount`).
    var prepDone: Int64 = 0
    /// Status before a relay prompt, restored when it is answered or withdrawn.
    var statusBeforeRelay: Status?

    /// Connecting or transferring: the screen should stay awake and the app open.
    var isActive: Bool {
        switch status {
        case .waiting, .connecting, .approval, .relay, .transferring: return true
        // Copying a long selection must not be suspended by auto-lock.
        case .preparing: return kind == .send
        default: return false
        }
    }

    /// Leaves the relay card for the status it interrupted (connecting if unknown).
    mutating func restoreAfterRelay() {
        guard status == .relay else { return }
        let prev = statusBeforeRelay
        status = (prev == nil || prev == .relay) ? .connecting : prev!
        statusBeforeRelay = nil
    }

    /// The user accepted the approval prompt: the core sends no close event.
    mutating func approvalAccepted() {
        guard status == .approval else { return }
        status = .connecting
        approval = nil
    }

    mutating func apply(_ event: SP2PEvent) {
        switch event {
        case .link(let url, _):
            shareURL = url
            if status == .preparing { status = .waiting }
        case .linkExpiry(let d):
            expiresAt = d
        case .signaling(let s):
            signaling = (s == "reconnected" || s == "waiting-for-sender") ? "" : s
        case .peer(let p):
            peerType = p
            if status == .waiting || status == .preparing { status = .connecting }
        case .verifyCode(let c):
            verifyCode = c
            if status == .waiting { status = .connecting }
        case .connection(let method, let state, let relayed, _):
            if state == "selected" {
                self.method = method
                self.relayed = relayed
            }
        case .metadata(let m):
            name = m.name
            size = m.size
            isFolder = m.isFolder
            fileCount = m.fileCount
            if status == .preparing { status = kind == .send ? .waiting : .connecting }
        case .approvalNeeded(let m):
            approval = m
            status = .approval
        case .progress(let d, let t):
            done = d
            total = t
            // Data flowing means any answered approval is over; only a pending
            // relay prompt keeps its card.
            if status != .relay { status = .transferring }
        case .relayPrompt:
            if status != .relay { statusBeforeRelay = status }
            status = .relay
        case .relayPromptClosed:
            restoreAfterRelay()
        case .rearm(_, let attempt, let max):
            rearm = Rearm(attempt: attempt, max: max)
            status = .waiting
            peerType = ""
            verifyCode = ""
            method = ""
        case .complete(let c):
            status = .done
            savedPath = c.savedPath
            durationMs = c.durationMs
            if kind == .send { done = c.totalBytes }
        case .error(let e):
            error = ErrorInfo(e)
            status = e.isCancelled ? .cancelled : .failed
        case .phase, .updateAvailable:
            break
        }
        if status != .approval { approval = nil }
    }
}

enum Screen: Equatable {
    case home
    case link(LinkState)
    case transfer(TransferState)
}
