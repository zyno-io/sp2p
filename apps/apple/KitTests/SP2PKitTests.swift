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
        // A local listener that accepts connections (kernel backlog) but never
        // answers, so the fetch is genuinely in flight when we cancel it.
        let (fd, port) = try Self.silentListener()
        defer { close(fd) }
        let link = try SP2PLink.parse("sp2p://127.0.0.1:\(port)/r#k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A")
        let client = SP2PClient()
        let start = Date()
        let task = Task { try await client.fetchPreview(link: link) }
        try await Task.sleep(nanoseconds: 500_000_000)
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("expected an error")
        } catch let e as SP2PError {
            XCTAssertEqual(e.code, "cancelled")
            XCTAssertLessThan(Date().timeIntervalSince(start), 10, "cancel should not wait for the 20 s timeout")
        }
    }

    /// A listening TCP socket on 127.0.0.1 with an ephemeral port that never accepts.
    private static func silentListener() throws -> (Int32, UInt16) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw POSIXError(.EIO) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard bound == 0, listen(fd, 8) == 0 else { close(fd); throw POSIXError(.EADDRINUSE) }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let got = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        guard got == 0 else { close(fd); throw POSIXError(.EIO) }
        return (fd, UInt16(bigEndian: addr.sin_port))
    }

    func testSendWithMissingFileFailsThroughEvents() async throws {
        let client = SP2PClient(configuration: .init(serverURL: "http://127.0.0.1:1"))
        let t = try client.startSend(urls: [URL(fileURLWithPath: "/nonexistent/sp2p-test-file")])
        let last: SP2PEvent? = try await withThrowingTaskGroup(of: SP2PEvent?.self) { group in
            group.addTask {
                var last: SP2PEvent?
                for await e in t.events { last = e }
                return last
            }
            group.addTask {
                try await Task.sleep(nanoseconds: 15_000_000_000)
                return nil
            }
            let first = try await group.next()!
            group.cancelAll()
            return first
        }
        guard case .error(let err)? = last else { return XCTFail("expected a final error, got \(String(describing: last))") }
        XCTAssertFalse(err.message.isEmpty)
    }
}
