// SPDX-License-Identifier: MIT

import SP2PKit
import UIKit
import XCTest

@testable import SP2P

@MainActor
private final class FakeHost: BackgroundTaskHost {
    var isInBackground = false
    var nextID = 1
    var begun: [UIBackgroundTaskIdentifier] = []
    var ended: [UIBackgroundTaskIdentifier] = []
    var expire: (@MainActor () -> Void)?

    func beginGrace(name: String, expiration: @escaping @MainActor () -> Void) -> UIBackgroundTaskIdentifier {
        let id = UIBackgroundTaskIdentifier(rawValue: nextID)
        nextID += 1
        begun.append(id)
        expire = expiration
        return id
    }

    func endGrace(_ id: UIBackgroundTaskIdentifier) { ended.append(id) }
}

@MainActor
private final class FakeNotifier: TransferNotifier {
    var requests = 0
    var posted: [BackgroundNotice] = []
    var cleared = 0
    func requestAuthorizationIfNeeded() { requests += 1 }
    func post(_ notice: BackgroundNotice) { posted.append(notice) }
    func clear() { cleared += 1 }
}

@MainActor
final class BackgroundGraceTests: XCTestCase {
    private func screen(_ kind: TransferState.Kind, _ status: TransferState.Status) -> Screen {
        .transfer(TransferState(kind: kind, status: status))
    }

    func testWhichStatusesHold() {
        for status in [TransferState.Status.connecting, .approval, .relay, .transferring] {
            XCTAssertTrue(BackgroundGrace.holds(screen(.receive, status)), "\(status)")
            XCTAssertTrue(BackgroundGrace.holds(screen(.send, status)), "\(status)")
        }
        XCTAssertTrue(BackgroundGrace.holds(screen(.send, .preparing)))
        XCTAssertFalse(BackgroundGrace.holds(screen(.receive, .preparing)))
        for status in [TransferState.Status.waiting, .done, .failed, .cancelled] {
            XCTAssertFalse(BackgroundGrace.holds(screen(.send, status)), "\(status)")
        }
        XCTAssertFalse(BackgroundGrace.holds(.home))
        XCTAssertFalse(BackgroundGrace.holds(.link(LinkState(status: .ready, host: "h", defaultServer: true, postQuantum: true))))
    }

    func testBeginAndEndAreIdempotent() {
        let host = FakeHost()
        let g = BackgroundGrace(host: host, notifier: FakeNotifier())
        let active = screen(.send, .transferring)
        g.update(from: .home, to: active)
        g.update(from: active, to: active)
        g.begin()
        XCTAssertEqual(host.begun.count, 1)
        XCTAssertTrue(g.isHolding)
        g.update(from: active, to: screen(.send, .done))
        g.end()
        XCTAssertEqual(host.ended, host.begun)
        XCTAssertFalse(g.isHolding)
    }

    func testWaitingDoesNotHoldAndReleasesWhenAReceiverLeaves() {
        let host = FakeHost()
        let g = BackgroundGrace(host: host, notifier: FakeNotifier())
        g.update(from: .home, to: screen(.send, .waiting))
        XCTAssertTrue(host.begun.isEmpty)
        g.update(from: screen(.send, .waiting), to: screen(.send, .connecting))
        XCTAssertEqual(host.begun.count, 1)
        g.update(from: screen(.send, .connecting), to: screen(.send, .waiting))  // re-armed
        XCTAssertEqual(host.ended.count, 1)
    }

    func testPermissionIsRequestedOnceWhenFirstActive() {
        let n = FakeNotifier()
        let g = BackgroundGrace(host: FakeHost(), notifier: n)
        g.update(from: .home, to: screen(.send, .waiting))
        XCTAssertEqual(n.requests, 0)
        g.update(from: .home, to: screen(.receive, .connecting))
        g.update(from: screen(.receive, .connecting), to: screen(.receive, .transferring))
        XCTAssertEqual(n.requests, 1)
    }

    func testExpirationWhileActivePostsPausedAndEnds() {
        let host = FakeHost()
        let n = FakeNotifier()
        let g = BackgroundGrace(host: host, notifier: n)
        let active = screen(.receive, .transferring)
        g.update(from: .home, to: active)
        host.expire?()
        XCTAssertEqual(n.posted, [.paused])
        XCTAssertFalse(g.isHolding)
        XCTAssertEqual(host.ended.count, 1)
        // Further progress in the background must not start another doomed task.
        g.update(from: active, to: active)
        XCTAssertEqual(host.begun.count, 1)
        // Back in front: a new grace period may begin, and the notice is cleared.
        g.didBecomeActive()
        XCTAssertEqual(n.cleared, 1)
        XCTAssertEqual(host.begun.count, 2)
    }

    func testExpirationWithContinuedTaskDoesNotNotify() {
        let host = FakeHost()
        let n = FakeNotifier()
        let g = BackgroundGrace(host: host, notifier: n)
        g.update(from: .home, to: screen(.send, .transferring))
        g.continuedActive = true
        host.expire?()
        XCTAssertTrue(n.posted.isEmpty)
    }

    func testCompletionNoticeOnlyInBackground() {
        let host = FakeHost()
        let n = FakeNotifier()
        let g = BackgroundGrace(host: host, notifier: n)
        let active = screen(.receive, .transferring)
        g.update(from: .home, to: active)
        g.update(from: active, to: screen(.receive, .done))
        XCTAssertTrue(n.posted.isEmpty)

        host.isInBackground = true
        g.update(from: .home, to: active)
        g.update(from: active, to: screen(.receive, .done))
        XCTAssertEqual(n.posted, [.finished(.receive)])
        g.update(from: active, to: screen(.send, .failed))
        XCTAssertEqual(n.posted.last, .failed(.send))
        g.update(from: active, to: screen(.send, .cancelled))
        XCTAssertEqual(n.posted.count, 2)
    }

    func testPausedCopyIsTruthful() {
        XCTAssertTrue(BackgroundNotice.paused.body.contains("will fail"))
    }
}
