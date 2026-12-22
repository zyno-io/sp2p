// SPDX-License-Identifier: MIT

import UIKit
import XCTest

/// Launches each fake state (see apps/apple/README.md) in light and dark and
/// keeps a screenshot named `<state>-<light|dark>`.
final class ScreenshotTests: XCTestCase {
    static let states = [
        "01-home", "02-send-waiting", "03-send-verify", "04-receive-preview",
        "05-receive-nondefault-host", "06-relay-prompt", "07-receive-progress",
        "08-receive-done", "09-error-wrong-code", "10-error-expired",
        "11-receive-done-photo", "12-send-preparing-photos", "13-send-reconnecting",
        "14-receive-connecting", "15-send-verifying", "16-send-done", "17-error-connection",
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

/// The home screen's paste button is a system control: check that it works and
/// matches the button next to it.
final class HomeButtonTests: XCTestCase {
    func testPasteFillsTheFieldAndButtonsMatch() {
        continueAfterFailure = false
        let link = "https://sp2p.io/r#k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A"
        UIPasteboard.general.string = link
        let app = XCUIApplication()
        app.launchArguments = ["-SP2PFakeState", "01-home", "-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()
        let paste = app.buttons["Paste"].firstMatch
        let receive = app.buttons["Receive"].firstMatch
        XCTAssertTrue(paste.waitForExistence(timeout: 20))
        XCTAssertEqual(paste.frame.width, receive.frame.width, accuracy: 1)
        XCTAssertEqual(paste.frame.height, receive.frame.height, accuracy: 1)
        XCTAssertEqual(
            app.buttons["Choose files…"].frame.height, app.buttons["Choose photos…"].frame.height, accuracy: 1)
        XCTAssertFalse(receive.isEnabled)

        paste.tap()
        let filled = expectation(
            for: NSPredicate(format: "value == %@", link), evaluatedWith: app.textFields.firstMatch)
        wait(for: [filled], timeout: 10)
        XCTAssertTrue(receive.isEnabled)

        let shot = XCTAttachment(screenshot: app.screenshot())
        shot.name = "home-pasted"
        shot.lifetime = .keepAlways
        add(shot)
    }
}
