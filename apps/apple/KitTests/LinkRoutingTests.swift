// SPDX-License-Identifier: MIT

import XCTest

@testable import SP2P

/// Links arrive through `.onOpenURL` as URLs; custom-scheme and Universal Links
/// must reach the parser with the fragment intact.
@MainActor
final class LinkRoutingTests: XCTestCase {
    private let code = "k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A"

    private func openedScreen(_ url: String) throws -> Screen {
        let model = AppModel()
        model.openLink(try XCTUnwrap(URL(string: url)).absoluteString)
        XCTAssertNil(model.notice)
        return model.screen
    }

    func testUniversalLinkOpensTheLinkScreen() throws {
        guard case .link(let state) = try openedScreen("https://sp2p.io/r#\(code)") else {
            return XCTFail("expected the link screen")
        }
        XCTAssertEqual(state.host, "sp2p.io")
    }

    func testCustomSchemeRoutesTheSame() throws {
        let a = try openedScreen("sp2p://sp2p.io/r#\(code)")
        let b = try openedScreen("https://sp2p.io/r#\(code)")
        XCTAssertEqual(a, b)
    }

    func testUniversalLinkWithoutFragmentIsRejected() {
        let model = AppModel()
        model.openLink("https://sp2p.io/r")
        XCTAssertEqual(model.screen, .home)
        XCTAssertNotNil(model.notice)
    }
}
