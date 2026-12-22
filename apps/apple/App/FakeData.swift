// SPDX-License-Identifier: MIT

import Foundation
import SP2PKit

/// Fixed data for screenshots: no network, no clock reads. Launch with
/// `-SP2PFakeState <name>`.
enum FakeData {
    static let code = "k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A"
    static let shareURL = "https://sp2p.io/r#\(code)"
    static let mib: Int64 = 1024 * 1024

    static let names = [
        "01-home", "02-send-waiting", "03-send-verify", "04-receive-preview",
        "05-receive-nondefault-host", "06-relay-prompt", "07-receive-progress",
        "08-receive-done", "09-error-wrong-code", "10-error-expired",
        "11-receive-done-photo", "12-send-preparing-photos", "13-send-reconnecting",
        "14-receive-connecting", "15-send-verifying", "16-send-done", "17-error-connection",
    ]

    static var now: Date { AppClock.fixed.now() }

    private static var sendBase: TransferState {
        var t = TransferState(kind: .send, status: .waiting)
        t.name = "design-assets"
        t.size = 412 * mib
        t.isFolder = true
        t.fileCount = 24
        t.shareURL = shareURL
        t.expiresAt = now.addingTimeInterval(24 * 3600 - 60)
        return t
    }

    private static var recvBase: TransferState {
        var t = TransferState(kind: .receive, status: .connecting)
        t.name = "design-assets"
        t.size = 1536 * mib
        t.isFolder = true
        t.fileCount = 48
        t.host = "sp2p.io"
        return t
    }

    private static func readyLink(host: String, defaultServer: Bool) -> LinkState {
        var l = LinkState(status: .ready, host: host, defaultServer: defaultServer, postQuantum: true)
        l.name = "design-assets"
        l.size = 1536 * mib
        l.isFolder = true
        l.fileCount = 48
        return l
    }

    static func screen(named name: String) -> Screen? {
        switch name {
        case "01-home":
            return .home
        case "02-send-waiting":
            return .transfer(sendBase)
        case "03-send-verify":
            var t = sendBase
            t.status = .connecting
            t.step = .route
            t.attempts = ["tcp": "trying", "webrtc": "trying"]
            t.peerType = "browser"
            t.verifyCode = "a3f81c07"
            return .transfer(t)
        case "04-receive-preview":
            return .link(readyLink(host: "sp2p.io", defaultServer: true))
        case "05-receive-nondefault-host":
            var l = readyLink(host: "files.example.net", defaultServer: false)
            l.postQuantum = false
            return .link(l)
        case "06-relay-prompt":
            var t = recvBase
            t.status = .relay
            return .transfer(t)
        case "07-receive-progress":
            var t = recvBase
            t.status = .transferring
            t.peerType = "cli"
            t.verifyCode = "a3f81c07"
            t.method = "webrtc"
            t.step = .data
            t.rate = TransferRate(bytesPerSecond: 11.4 * Double(mib))
            t.done = 612 * mib
            t.total = 1536 * mib
            return .transfer(t)
        case "08-receive-done":
            var t = recvBase
            t.status = .done
            t.done = t.size
            t.total = t.size
            t.durationMs = 38_400
            t.method = "webrtc"
            t.savedPath = "/var/mobile/Containers/Data/Application/SP2P/Documents/Received/design-assets"
            return .transfer(t)
        case "09-error-wrong-code":
            var l = LinkState(status: .failed, host: "sp2p.io", defaultServer: true, postQuantum: true)
            l.error = ErrorInfo(
                code: "wrong_code", message: "The code doesn't match. Check the link.",
                detail: "preview rejected by the sender")
            return .link(l)
        case "10-error-expired":
            var t = recvBase
            t.status = .failed
            t.step = .peer
            t.error = ErrorInfo(
                code: "link_expired", message: "This link has expired or was closed.",
                detail: "session not found")
            return .transfer(t)
        case "11-receive-done-photo":
            var t = recvBase
            t.status = .done
            t.name = "IMG_4021.HEIC"
            t.size = 3_400_000
            t.isFolder = false
            t.fileCount = 1
            t.done = t.size
            t.total = t.size
            t.durationMs = 1_800
            t.method = "tcp"
            t.savedPath = "/var/mobile/Containers/Data/Application/SP2P/Documents/Received/IMG_4021.HEIC"
            return .transfer(t)
        case "12-send-preparing-photos":
            var t = TransferState(kind: .send, status: .preparing)
            t.name = "5 photos and videos"
            t.fileCount = 5
            t.prepDone = 2
            t.copying = true
            return .transfer(t)
        case "13-send-reconnecting":
            var t = sendBase
            t.signaling = "reconnecting"
            return .transfer(t)
        case "14-receive-connecting":
            var t = recvBase
            t.step = .peer
            return .transfer(t)
        case "15-send-verifying":
            var t = sendBase
            t.status = .transferring
            t.step = .data
            t.peerType = "cli"
            t.verifyCode = "a3f81c07"
            t.method = "tcp"
            t.done = t.size
            t.total = t.size
            return .transfer(t)
        case "16-send-done":
            var t = sendBase
            t.status = .done
            t.step = .data
            t.method = "webrtc"
            t.relayed = true
            t.done = t.size
            t.durationMs = 96_000
            return .transfer(t)
        case "17-error-connection":
            var t = recvBase
            t.status = .failed
            t.step = .route
            t.peerType = "browser"
            t.attempts = ["tcp": "failed", "webrtc": "failed"]
            t.error = ErrorInfo(
                code: "p2p_failed", message: "Couldn't connect to the other device.",
                detail: "all connection methods failed")
            return .transfer(t)
        default:
            return nil
        }
    }
}
