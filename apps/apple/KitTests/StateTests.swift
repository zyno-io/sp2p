// SPDX-License-Identifier: MIT

import SP2PKit
import XCTest

@testable import SP2P

/// The transfer state reducer, without the core.
final class StateTests: XCTestCase {
    private func receive(_ status: TransferState.Status = .connecting) -> TransferState {
        TransferState(kind: .receive, status: status)
    }

    func testAcceptedApprovalLeavesTheApprovalCard() {
        var t = receive()
        t.apply(.approvalNeeded(.init(name: "a.bin", size: 10, isFolder: false, fileCount: 1)))
        XCTAssertEqual(t.status, .approval)
        XCTAssertNotNil(t.approval)
        t.approvalAccepted()
        XCTAssertEqual(t.status, .connecting)
        XCTAssertNil(t.approval)
    }

    func testProgressOverridesApproval() {
        var t = receive()
        t.apply(.approvalNeeded(.init(name: "a.bin", size: 10, isFolder: false, fileCount: 1)))
        t.apply(.progress(done: 1, total: 10))
        XCTAssertEqual(t.status, .transferring)
        XCTAssertNil(t.approval)
    }

    func testRelayAnswerRestoresTheStatusBeforeThePrompt() {
        var t = receive(.connecting)
        t.apply(.relayPrompt)
        XCTAssertEqual(t.status, .relay)
        t.apply(.progress(done: 1, total: 10))  // a pending prompt keeps its card
        XCTAssertEqual(t.status, .relay)
        t.restoreAfterRelay()
        XCTAssertEqual(t.status, .connecting)
        t.apply(.progress(done: 2, total: 10))
        XCTAssertEqual(t.status, .transferring)
    }

    func testRelayPromptClosedRestoresPreviousStatus() {
        var t = receive(.transferring)
        t.apply(.relayPrompt)
        t.apply(.relayPromptClosed)
        XCTAssertEqual(t.status, .transferring)
        var u = receive(.relay)  // no remembered status: fall back to connecting
        u.restoreAfterRelay()
        XCTAssertEqual(u.status, .connecting)
    }

    func testProgressAfterRelayAnswerShowsProgress() {
        var t = receive(.connecting)
        t.apply(.relayPrompt)
        t.restoreAfterRelay()
        t.apply(.progress(done: 5, total: 10))
        XCTAssertEqual(t.status, .transferring)
        XCTAssertEqual(t.done, 5)
    }

    func testSendStepsFollowTheCore() {
        var t = TransferState(kind: .send, status: .preparing)
        t.apply(.phase("connecting"))
        XCTAssertEqual(t.step, .server)
        t.apply(.phase("registered"))
        XCTAssertEqual(t.step, .peer)
        t.apply(.peer("browser"))
        t.apply(.phase("key_exchange"))
        XCTAssertEqual(t.step, .keys)
        t.apply(.verifyCode("a3f81c07"))
        t.apply(.phase("p2p_connecting"))
        XCTAssertEqual(t.step, .route)
        t.apply(.connection(method: "tcp", state: "trying", relayed: false, detail: ""))
        t.apply(.connection(method: "webrtc", state: "trying", relayed: false, detail: ""))
        XCTAssertEqual(StepText.detail(.route, t, state: .active), "Trying TCP and WebRTC")
        t.apply(.connection(method: "tcp", state: "failed", relayed: false, detail: "x"))
        XCTAssertEqual(StepText.detail(.route, t, state: .active), "TCP failed · Trying WebRTC")
        t.apply(.connection(method: "webrtc", state: "selected", relayed: true, detail: ""))
        t.apply(.phase("p2p_connected"))
        XCTAssertEqual(t.step, .data)
        XCTAssertEqual(StepText.title(.route, t, state: .done), "Connected through a relay")
        t.apply(.progress(done: 10, total: 10))
        XCTAssertEqual(StepText.title(.data, t, state: .active), "Waiting for the receiver to verify")
    }

    func testReceiverJoinsAfterReachingTheServer() {
        var t = receive()
        t.apply(.phase("connecting"))
        t.apply(.phase("key_exchange"))  // sent before the session is joined
        XCTAssertEqual(t.step, .peer)
        t.apply(.peer("cli"))
        XCTAssertEqual(t.step, .keys)
    }

    func testRearmGoesBackToWaiting() {
        var t = TransferState(kind: .send, status: .connecting)
        t.apply(.verifyCode("a3f81c07"))
        t.apply(.connection(method: "tcp", state: "failed", relayed: false, detail: ""))
        t.apply(.rearm(reason: "x", attempt: 1, max: 5))
        t.apply(.phase("registered"))
        XCTAssertEqual(t.status, .waiting)
        XCTAssertEqual(t.step, .peer)
        XCTAssertTrue(t.attempts.isEmpty)
    }

    func testFailureMarksTheStepItHappenedIn() {
        var t = receive()
        t.apply(.phase("p2p_connecting"))
        t.status = .failed
        XCTAssertEqual(StepText.state(.keys, t), .done)
        XCTAssertEqual(StepText.state(.route, t), .failed)
        XCTAssertEqual(StepText.state(.data, t), .pending)
    }

    func testSpeedAndTimeLeftFollowRecentProgress() {
        var t = receive()
        let start = Date(timeIntervalSince1970: 1_000)
        t.apply(.progress(done: 0, total: 10_000), now: start)
        XCTAssertNil(t.secondsLeft)
        for i in 1...10 {  // 100 B/s
            t.apply(.progress(done: Int64(i) * 100, total: 10_000), now: start.addingTimeInterval(Double(i)))
        }
        XCTAssertEqual(t.rate.bytesPerSecond ?? 0, 100, accuracy: 0.01)
        XCTAssertEqual(t.secondsLeft, 90)
        for i in 1...6 {  // then 1000 B/s: the old speed leaves the window
            t.apply(.progress(done: 1_000 + Int64(i) * 1_000, total: 10_000), now: start.addingTimeInterval(10 + Double(i)))
        }
        XCTAssertEqual(t.rate.bytesPerSecond ?? 0, 1_000, accuracy: 0.01)
        XCTAssertEqual(t.secondsLeft, 3)
    }
}

/// Staging dirs and the Save to Photos decision (no Photos library needed).
final class StagingTests: XCTestCase {
    private var root: URL!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("stagingtests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: root)
    }

    func testCopyKeepsNameAndMakesDuplicatesUnique() throws {
        let src = root.appendingPathComponent("IMG_1.HEIC")
        try Data("x".utf8).write(to: src)
        let dir = try SendStaging.begin(in: root.appendingPathComponent("staging"))
        defer { SendStaging.end(dir) }
        let a = try SendStaging.copyIn(src)
        let b = try SendStaging.copyIn(src)
        XCTAssertEqual(a.lastPathComponent, "IMG_1.HEIC")
        XCTAssertEqual(b.lastPathComponent, "IMG_1 2.HEIC")
        XCTAssertEqual(a.deletingLastPathComponent().path, dir.path)
        XCTAssertTrue(FileManager.default.fileExists(atPath: src.path), "the original is only copied")
    }

    func testEndRemovesTheDirAndCopyInFailsAfterwards() throws {
        let src = root.appendingPathComponent("a.mov")
        try Data("x".utf8).write(to: src)
        let dir = try SendStaging.begin(in: root.appendingPathComponent("staging"))
        _ = try SendStaging.copyIn(src)
        SendStaging.end(dir)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.path))
        XCTAssertThrowsError(try SendStaging.copyIn(src))
    }

    func testPurgeStaleRemovesLeftovers() throws {
        let staging = root.appendingPathComponent("staging")
        let stale = try SendStaging.begin(in: staging)
        try Data("x".utf8).write(to: stale.appendingPathComponent("old.jpg"))
        SendStaging.purgeStale(in: staging)
        XCTAssertFalse(FileManager.default.fileExists(atPath: staging.path))
    }

    func testMediaKindFollowsUTType() {
        func kind(_ p: String, folder: Bool = false, count: Int64 = 1) -> ReceivedMedia.Kind? {
            ReceivedMedia.kind(path: p, isFolder: folder, fileCount: count)
        }
        XCTAssertEqual(kind("/x/IMG_1.HEIC"), .photo)
        XCTAssertEqual(kind("/x/a.jpg"), .photo)
        XCTAssertEqual(kind("/x/a.png"), .photo)
        XCTAssertEqual(kind("/x/a.MOV"), .video)
        XCTAssertEqual(kind("/x/a.mp4"), .video)
        XCTAssertNil(kind("/x/a.pdf"))
        XCTAssertNil(kind("/x/a.zip"))
        XCTAssertNil(kind("/x/noext"))
        XCTAssertNil(kind("/x/a.jpg", folder: true, count: 3))
        XCTAssertNil(kind("/x/a.jpg", count: 2))
        XCTAssertNil(kind(""))
    }

    func testMediaKindIgnoresADirectoryNamedLikeAPhoto() throws {
        let d = root.appendingPathComponent("trip.jpg")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        XCTAssertNil(ReceivedMedia.kind(path: d.path, isFolder: false, fileCount: 1))
    }
}

final class MediaGateTests: XCTestCase {
    private var root: URL!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("gatetests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }

    override func tearDown() { try? FileManager.default.removeItem(at: root) }

    private func kind(_ name: String) throws -> ReceivedMedia.Kind? {
        let u = root.appendingPathComponent(name)
        try Data("x".utf8).write(to: u)  // real file: the contentTypeKey branch runs
        return ReceivedMedia.kind(path: u.path, isFolder: false, fileCount: 1)
    }

    func testPhotosAcceptsItsImageTypesOnly() throws {
        for n in ["a.jpg", "a.heic", "a.heif", "a.png", "a.gif", "a.tiff", "a.webp", "a.dng"] {
            XCTAssertEqual(try kind(n), .photo, n)
        }
        XCTAssertNil(try kind("a.svg"))
        XCTAssertNil(try kind("a.bmp.txt"))
    }

    func testIncompatibleVideoIsRejected() throws {
        // Not a decodable movie, so the Photos album rejects it.
        XCTAssertNil(try kind("a.mov"))
    }

    func testOutOfSpaceMapping() {
        let e = CocoaError(.fileWriteOutOfSpace)
        XCTAssertTrue(SendStaging.isOutOfSpace(e))
        let wrapped = NSError(domain: "x", code: 1, userInfo: [NSUnderlyingErrorKey: e as NSError])
        XCTAssertTrue(SendStaging.isOutOfSpace(wrapped))
        XCTAssertTrue(SendStaging.loadFailureMessage(e, index: 1, count: 2).contains("free space"))
        XCTAssertTrue(SendStaging.loadFailureMessage(nil, index: 1, count: 2).contains("iCloud"))
        XCTAssertFalse(SendStaging.isOutOfSpace(CocoaError(.fileReadNoSuchFile)))
    }

    /// A sender's link survives a dropped socket: the core reports reconnecting,
    /// then reconnected (and may re-arm after a failed pairing). The share link
    /// and expiry stay, and the card goes back to waiting.
    func testLinkSurvivesReconnectAndRearm() {
        var t = TransferState(kind: .send, status: .preparing)
        t.apply(.link(shareURL: "https://sp2p.io/r#abc", code: "abc"))
        t.apply(.linkExpiry(Date(timeIntervalSince1970: 1_000)))
        XCTAssertEqual(t.status, .waiting)
        t.apply(.signaling("reconnecting"))
        XCTAssertEqual(t.signaling, "reconnecting")
        XCTAssertEqual(t.status, .waiting)
        t.apply(.signaling("reconnected"))
        XCTAssertEqual(t.signaling, "")
        t.apply(.peer("cli"))
        XCTAssertEqual(t.status, .connecting)
        t.apply(.rearm(reason: "pairing_failed", attempt: 1, max: 3))
        XCTAssertEqual(t.status, .waiting)
        XCTAssertEqual(t.shareURL, "https://sp2p.io/r#abc")
        XCTAssertEqual(t.expiresAt, Date(timeIntervalSince1970: 1_000))
        XCTAssertEqual(t.peerType, "")
        XCTAssertFalse(BackgroundGrace.holds(.transfer(t)))
    }
}
