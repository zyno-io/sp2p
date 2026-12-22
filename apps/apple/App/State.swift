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
    var size: Int64 = -1  // -1: not known yet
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
    /// The stages every transfer goes through, in order.
    enum Step: Int, CaseIterable, Comparable {
        case server, peer, keys, route, data
        static func < (a: Step, b: Step) -> Bool { a.rawValue < b.rawValue }
    }
    struct Rearm: Equatable {
        var attempt: Int
        var max: Int
    }

    var kind: Kind
    var status: Status
    var name = ""
    var size: Int64 = -1  // -1: not known yet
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
    /// Photos are still being copied out of the library.
    var copying = false
    /// The stage in progress; earlier ones are done.
    var step: Step = .server
    /// Each connection method's latest state ("trying", "connected", "failed", "skipped").
    var attempts: [String: String] = [:]
    var rate = TransferRate()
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

    /// Everything is sent; the receiver is checking it (or this device is
    /// checking and saving what it received).
    var isFinishing: Bool { status == .transferring && total > 0 && done >= total }

    /// Seconds left at the current speed; nil when unknown.
    var secondsLeft: Int? {
        guard total > done, let speed = rate.bytesPerSecond, speed >= 1 else { return nil }
        let s = (Double(total - done) / speed).rounded(.up)
        return s < 360_000 ? Int(s) : nil  // 100 hours: not a useful estimate
    }

    /// Average speed of a finished transfer in bytes per second.
    var averageSpeed: Double? {
        durationMs > 0 && done > 0 ? Double(done) / (Double(durationMs) / 1000) : nil
    }

    private mutating func advance(to s: Step) { step = max(step, s) }

    private mutating func enter(phase: String) {
        switch phase {
        case "registered", "peer_joined": advance(to: .peer)
        // A receiver reports this once it reaches the server, before it has
        // joined the sender's session; `.peer` moves it on.
        case "key_exchange": advance(to: kind == .send ? .keys : .peer)
        case "p2p_connecting": advance(to: .route)
        case "p2p_connected", "awaiting_approval", "transferring": advance(to: .data)
        default: break
        }
    }

    mutating func apply(_ event: SP2PEvent, now: Date = .now) {
        switch event {
        case .link(let url, _):
            shareURL = url
            advance(to: .peer)
            if status == .preparing { status = .waiting }
        case .linkExpiry(let d):
            expiresAt = d
        case .signaling(let s):
            signaling = s == "reconnected" ? "" : s
        case .peer(let p):
            peerType = p
            advance(to: .keys)
            if status == .waiting || status == .preparing { status = .connecting }
        case .verifyCode(let c):
            verifyCode = c
            advance(to: .route)
            if status == .waiting { status = .connecting }
        case .connection(let method, let state, let relayed, _):
            if state == "selected" {
                self.method = method
                self.relayed = relayed
            } else {
                attempts[method] = state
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
            advance(to: .data)
            rate.add(bytes: d, at: now)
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
            relayed = false
            step = .peer
            attempts = [:]
            rate = TransferRate()
        case .complete(let c):
            status = .done
            savedPath = c.savedPath
            durationMs = c.durationMs
            done = c.totalBytes
        case .error(let e):
            error = ErrorInfo(e)
            status = e.isCancelled ? .cancelled : .failed
        case .phase(let p):
            enter(phase: p)
        case .updateAvailable:
            break
        }
        if status != .approval { approval = nil }
    }
}

/// Current speed over the last few seconds of progress events, so it follows
/// changes without jumping on every event.
struct TransferRate: Equatable {
    private struct Sample: Equatable {
        var at: Date
        var bytes: Int64
    }
    static let window: TimeInterval = 5
    static let minimumSpan: TimeInterval = 0.5

    private var samples: [Sample] = []
    private(set) var bytesPerSecond: Double?

    init(bytesPerSecond: Double? = nil) { self.bytesPerSecond = bytesPerSecond }

    mutating func add(bytes: Int64, at now: Date) {
        samples.append(Sample(at: now, bytes: bytes))
        // Keep one sample at or before the window's start, so the span covers it.
        while samples.count > 2, now.timeIntervalSince(samples[1].at) >= Self.window { samples.removeFirst() }
        let span = now.timeIntervalSince(samples[0].at)
        guard span >= Self.minimumSpan else { return }
        bytesPerSecond = max(0, Double(bytes - samples[0].bytes) / span)
    }
}

enum Screen: Equatable {
    case home
    case link(LinkState)
    case transfer(TransferState)
}
