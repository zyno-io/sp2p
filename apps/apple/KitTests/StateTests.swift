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
}
