// SPDX-License-Identifier: MIT

import Foundation
import XCTest

@testable import SP2P

@MainActor
private final class FakeHandle: ContinuedTaskHandle {
    let progress = Progress()
    var onExpire: (@MainActor () -> Void)?
    var completed: [Bool] = []
    func complete(success: Bool) { completed.append(success) }
}

@MainActor
private final class FakeScheduler: ContinuedTaskScheduler {
    var accept = true
    var submitted: [(id: String, title: String, subtitle: String)] = []
    var launch: (@MainActor (ContinuedTaskHandle) -> Void)?

    func submit(
        identifier: String, title: String, subtitle: String,
        launch: @escaping @MainActor (ContinuedTaskHandle) -> Void
    ) -> Bool {
        submitted.append((identifier, title, subtitle))
        self.launch = launch
        return accept
    }
}

@MainActor
final class ContinuedProcessingTests: XCTestCase {
    private func screen(
        _ kind: TransferState.Kind, _ status: TransferState.Status, done: Int64 = 0, total: Int64 = 0
    ) -> Screen {
        var t = TransferState(kind: kind, status: status)
        t.name = "secret-name.pdf"
        t.size = 2048
        t.fileCount = 1
        t.done = done
        t.total = total
        return .transfer(t)
    }

    private func make() -> (ContinuedProcessing, FakeScheduler) {
        let s = FakeScheduler()
        return (ContinuedProcessing(scheduler: s), s)
    }

    func testNoSubmitForASendThatNeverConnects() {
        let (c, s) = make()
        c.sync(screen(.send, .preparing), inBackground: false)
        c.sync(screen(.send, .waiting), inBackground: false)
        c.sync(screen(.send, .waiting), inBackground: false)
        XCTAssertTrue(s.submitted.isEmpty)
    }

    func testSubmitsOnceWhenTransferringInTheForegroundWithGenericText() {
        let (c, s) = make()
        c.sync(screen(.send, .connecting), inBackground: false)
        c.sync(screen(.send, .transferring, done: 1, total: 10), inBackground: false)
        XCTAssertEqual(s.submitted.count, 1)
        XCTAssertEqual(s.submitted[0].title, "Sending with SP2P")
        XCTAssertFalse(s.submitted[0].subtitle.contains("secret"))
        XCTAssertTrue(s.submitted[0].id.hasPrefix(ContinuedProcessing.identifierPrefix + "."))
    }

    func testNoSubmitFromTheBackground() {
        let (c, s) = make()
        c.sync(screen(.send, .transferring), inBackground: true)
        XCTAssertTrue(s.submitted.isEmpty)
    }

    func testFailedSubmitCanBeRetried() {
        let (c, s) = make()
        s.accept = false
        c.sync(screen(.receive, .connecting), inBackground: false)
        s.accept = true
        c.sync(screen(.receive, .connecting), inBackground: false)
        XCTAssertEqual(s.submitted.count, 2)
    }

    func testLaunchReportsProgressImmediatelyAndKeepsItAdvancing() {
        let (c, s) = make()
        c.sync(screen(.receive, .connecting), inBackground: false)
        let h = FakeHandle()
        s.launch?(h)
        XCTAssertTrue(c.isRunning)
        XCTAssertEqual(h.progress.totalUnitCount, 1000)
        XCTAssertGreaterThan(h.progress.completedUnitCount, 0)
        c.sync(screen(.receive, .transferring, done: 5, total: 10), inBackground: true)
        XCTAssertEqual(h.progress.completedUnitCount, 500)
    }

    func testCompletionMapping() {
        func run(_ end: Screen) -> [Bool] {
            let (c, s) = make()
            c.sync(screen(.receive, .connecting), inBackground: false)
            let h = FakeHandle()
            s.launch?(h)
            c.sync(end, inBackground: false)
            XCTAssertFalse(c.isRunning)
            return h.completed
        }
        XCTAssertEqual(run(screen(.receive, .done)), [true])
        XCTAssertEqual(run(screen(.receive, .failed)), [false])
        XCTAssertEqual(run(screen(.receive, .cancelled)), [true])
        XCTAssertEqual(run(.home), [true])
        XCTAssertEqual(run(screen(.send, .waiting)), [true])  // re-arm: not a failure
    }

    func testLateLaunchAfterEndCompletesTheTask() {
        let (c, s) = make()
        c.sync(screen(.receive, .connecting), inBackground: false)
        c.sync(screen(.receive, .failed), inBackground: false)  // ended before the system launched it
        let h = FakeHandle()
        s.launch?(h)
        XCTAssertEqual(h.completed, [false])
        XCTAssertFalse(c.isRunning)
    }

    func testExpiryEndsFailedAndNotifies() {
        let (c, s) = make()
        var expired = 0
        c.onExpire = { expired += 1 }
        c.sync(screen(.receive, .transferring), inBackground: false)
        let h = FakeHandle()
        s.launch?(h)
        h.onExpire?()
        XCTAssertEqual(h.completed, [false])
        XCTAssertEqual(expired, 1)
        XCTAssertFalse(c.isRunning)
        c.sync(screen(.receive, .transferring), inBackground: true)  // no restart from the background
        XCTAssertEqual(s.submitted.count, 1)
    }
}
