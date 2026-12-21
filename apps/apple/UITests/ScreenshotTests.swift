// SPDX-License-Identifier: MIT

import XCTest

/// Launches each fake state (see apps/apple/README.md) in light and dark and
/// keeps a screenshot named `<state>-<light|dark>`.
final class ScreenshotTests: XCTestCase {
    static let states = [
        "01-home", "02-send-waiting", "03-send-verify", "04-receive-preview",
        "05-receive-nondefault-host", "06-relay-prompt", "07-receive-progress",
        "08-receive-done", "09-error-wrong-code", "10-error-expired",
        "11-receive-done-photo", "12-send-preparing-photos", "13-send-reconnecting",
    ]

    override func setUp() {
        continueAfterFailure = false
    }

    func testAllStates() {
        for state in Self.states {
            for mode in ["light", "dark"] {
                capture(state: state, mode: mode)
            }
        }
    }

    private func capture(state: String, mode: String) {
        // "-AppleInterfaceStyle Light" is not a valid value, so set the
        // simulator's appearance explicitly for both modes.
        XCUIDevice.shared.appearance = mode == "dark" ? .dark : .light
        let app = XCUIApplication()
        app.launchArguments = [
            "-SP2PFakeState", state,
            "-AppleLanguages", "(en)", "-AppleLocale", "en_US",
        ]
        app.launch()
        XCTAssertTrue(app.navigationBars["SP2P"].waitForExistence(timeout: 20), "\(state)-\(mode): app did not appear")
        XCTAssertTrue(
            app.descendants(matching: .any)["fake-\(state)"].waitForExistence(timeout: 10),
            "\(state)-\(mode): fake state root did not appear")
        // Let layout and animations settle.
        Thread.sleep(forTimeInterval: 0.8)

        let shot = XCTAttachment(screenshot: app.screenshot())
        shot.name = "\(state)-\(mode)"
        shot.lifetime = .keepAlways
        add(shot)
        app.terminate()
    }
}
