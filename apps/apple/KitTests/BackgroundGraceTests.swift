// SPDX-License-Identifier: MIT

import SP2PKit
import UIKit
import XCTest

@testable import SP2P

@MainActor
private final class FakeHost: BackgroundTaskHost {
    var isInBackground = false
    var graceTimeRemaining: TimeInterval = 30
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
    var scheduled: [(BackgroundNotice, TimeInterval)] = []
    var cancelled: [BackgroundNotice] = []
    var completions: [@MainActor () -> Void] = []
    var cleared = 0
    func requestAuthorizationIfNeeded() { requests += 1 }
    func post(_ notice: BackgroundNotice, completion: @escaping @MainActor () -> Void) {
        posted.append(notice)
        completions.append(completion)
    }
    func schedule(_ notice: BackgroundNotice, after delay: TimeInterval) { scheduled.append((notice, delay)) }
    func cancelScheduled(_ notice: BackgroundNotice) { cancelled.append(notice) }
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

    func testExpirationOnlyReleasesTheTask() {
        let host = FakeHost()
        let n = FakeNotifier()
        let g = BackgroundGrace(host: host, notifier: n)
        let active = screen(.receive, .transferring)
        g.update(from: .home, to: active)
        host.expire?()
        XCTAssertTrue(n.posted.isEmpty)  // the notice was scheduled ahead of time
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

    func testPausedNoticeIsScheduledBeforeTheGraceEnds() {
        let host = FakeHost()
        let n = FakeNotifier()
        let g = BackgroundGrace(host: host, notifier: n)
        let active = screen(.receive, .transferring)
        g.update(from: .home, to: active)
        host.isInBackground = true
        host.graceTimeRemaining = 28
        g.didEnterBackground()
        g.didEnterBackground()
        XCTAssertEqual(n.scheduled.count, 1)
        XCTAssertEqual(n.scheduled[0].0, .paused)
        XCTAssertEqual(n.scheduled[0].1, 23, accuracy: 0.01)
        // Returning to the front removes it.
        g.didBecomeActive()
        XCTAssertEqual(n.cancelled, [.paused])
    }

    func testPausedNoticeIsClampedAndRemovedOnTerminalState() {
        let host = FakeHost()
        let n = FakeNotifier()
        let g = BackgroundGrace(host: host, notifier: n)
        let active = screen(.receive, .transferring)
        g.update(from: .home, to: active)
        host.isInBackground = true
        host.graceTimeRemaining = 3
        g.didEnterBackground()
        XCTAssertEqual(n.scheduled[0].1, 1, accuracy: 0.01)
        g.update(from: active, to: screen(.receive, .waiting))
        XCTAssertEqual(n.cancelled, [.paused])
    }

    func testNoPausedNoticeWhenNothingIsActiveOrContinuedRuns() {
        let host = FakeHost()
        let n = FakeNotifier()
        let g = BackgroundGrace(host: host, notifier: n)
        host.isInBackground = true
        g.update(from: .home, to: screen(.send, .waiting))
        g.didEnterBackground()
        XCTAssertTrue(n.scheduled.isEmpty)
        g.continuedActive = true
        g.update(from: .home, to: screen(.send, .transferring))
        XCTAssertTrue(n.scheduled.isEmpty)
    }

    func testContinuedExpiryPostsPausedOnlyInBackgroundWhileActive() {
        let host = FakeHost()
        let n = FakeNotifier()
        let g = BackgroundGrace(host: host, notifier: n)
        g.update(from: .home, to: screen(.send, .transferring))
        g.continuedActive = true
        g.continuedExpired()
        XCTAssertTrue(n.posted.isEmpty)  // in front
        XCTAssertFalse(g.continuedActive)
        host.isInBackground = true
        g.continuedExpired()
        XCTAssertEqual(n.posted, [.paused])
    }

    func testCompletionNoticeOnlyInBackgroundAndTaskEndsAfterPost() {
        let host = FakeHost()
        let n = FakeNotifier()
        let g = BackgroundGrace(host: host, notifier: n)
        let active = screen(.receive, .transferring)
        g.update(from: .home, to: active)
        g.update(from: active, to: screen(.receive, .done))
        XCTAssertTrue(n.posted.isEmpty)
        XCTAssertFalse(g.isHolding)

        host.isInBackground = true
        g.update(from: .home, to: active)
        g.update(from: active, to: screen(.receive, .done))
        XCTAssertEqual(n.posted, [.finished(.receive)])
        XCTAssertTrue(g.isHolding, "the task stays until the notice is accepted")
        n.completions.last?()
        XCTAssertFalse(g.isHolding)

        g.update(from: .home, to: active)
        g.update(from: active, to: screen(.send, .failed))
        XCTAssertEqual(n.posted.last, .failed(.send))
        g.update(from: active, to: screen(.send, .cancelled))
        XCTAssertEqual(n.posted.count, 2)
    }

    func testPausedCopyIsTruthful() {
        XCTAssertTrue(BackgroundNotice.paused.body.contains("will fail"))
    }
}
