// SPDX-License-Identifier: MIT

import XCTest

@testable import SP2PKit

/// Runs against the real Appcore.xcframework (the simulator slice).
final class SP2PKitTests: XCTestCase {
    func testParsesFullLink() throws {
        let link = try SP2PLink.parse("https://sp2p.io/r#k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A")
        XCTAssertEqual(link.host, "sp2p.io")
        XCTAssertEqual(link.sessionID, "k7m2p9xq")
        XCTAssertTrue(link.isDefaultServer("https://sp2p.io"))
        XCTAssertTrue(link.shareURL.hasPrefix("https://sp2p.io/r#"))
    }

    func testParsesCustomSchemeAndBareCode() throws {
        let a = try SP2PLink.parse("sp2p://sp2p.io/r#k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A")
        let b = try SP2PLink.parse("k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A")
        XCTAssertEqual(a.sessionID, b.sessionID)
        XCTAssertEqual(b.host, "sp2p.io")
    }

    func testNonDefaultHost() throws {
        let link = try SP2PLink.parse("https://files.example.net/r#k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A")
        XCTAssertFalse(link.isDefaultServer("https://sp2p.io"))
        XCTAssertEqual(link.host, "files.example.net")
    }

    func testInvalidLinkErrorCarriesCodeAndMessage() {
        XCTAssertThrowsError(try SP2PLink.parse("not a link")) { error in
            let e = error as? SP2PError
            XCTAssertEqual(e?.code, "invalid_link")
            XCTAssertEqual(e?.message, "That isn't a valid sp2p link or code.")
            XCTAssertFalse(e?.message.isEmpty ?? true)
        }
    }

    func testCoreVersionAndNewerVersion() {
        XCTAssertFalse(SP2PClient.coreVersion.isEmpty)
        XCTAssertTrue(SP2PClient.isNewer("1.2.0", than: "1.1.9"))
        XCTAssertFalse(SP2PClient.isNewer("1.0.0", than: "1.1.0"))
    }

    func testFetchPreviewHonorsCancellation() async throws {
        // A closed local port: the fetch fails fast or is cancelled; either
        // way it must throw an SP2PError and not hang.
        let link = try SP2PLink.parse("sp2p://127.0.0.1:1/r#k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A")
        let client = SP2PClient()
        let task = Task { try await client.fetchPreview(link: link) }
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("expected an error")
        } catch let e as SP2PError {
            XCTAssertFalse(e.code.isEmpty)
            XCTAssertFalse(e.message.isEmpty)
        }
    }

    func testSendWithMissingFileFailsThroughEvents() async throws {
        let client = SP2PClient(configuration: .init(serverURL: "http://127.0.0.1:1"))
        let t = try client.startSend(urls: [URL(fileURLWithPath: "/nonexistent/sp2p-test-file")])
        var last: SP2PEvent?
        for await e in t.events { last = e }
        guard case .error(let err)? = last else { return XCTFail("expected a final error, got \(String(describing: last))") }
        XCTAssertFalse(err.message.isEmpty)
    }
}
