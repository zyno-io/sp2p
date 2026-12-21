# SP2P for iOS

Native SwiftUI app (iOS 17+, bundle id `io.zyno.sp2p`) over the Go core
(`appcore/`, bound with gomobile). Simulator only for now: no signing is set up.

## Layout

```
project.yml                  XcodeGen spec (SP2P.xcodeproj and App/Info.plist are generated, gitignored)
App/                         SwiftUI app: AppModel (state + actions), views, fake data
Packages/SP2PKit/            Swift package: async/await wrapper over Appcore.xcframework (gitignored, built)
KitTests/                    SP2PKit unit tests (run against the real xcframework)
UITests/                     Screenshot tests over the fake states
scripts/build.sh             xcframework -> SP2PKit, then xcodegen
scripts/export-screenshots.sh  .xcresult -> PNGs
```

`SP2PKit` mirrors the core: `SP2PLink.parse`, `SP2PClient.fetchPreview`
(cancellable), `startReceive`, `startSend`; an `SP2PTransfer` exposes
`events: AsyncStream<SP2PEvent>` plus `cancel()`, `approve(_:)`,
`answerRelay(_:)`. Core errors become `SP2PError` (`code`, `message`, `detail`).
`message` is shown as is; `detail` goes behind "Details".

## Dev loop

Needs macOS, Xcode, Go and `xcodegen` (`brew install xcodegen`).

```bash
apps/apple/scripts/build.sh                 # xcframework + project (rerun after Go changes)
cd apps/apple
xcodebuild build -project SP2P.xcodeproj -scheme SP2P \
  -destination 'platform=iOS Simulator,name=iPhone 17' CODE_SIGNING_ALLOWED=NO
xcodebuild test  -project SP2P.xcodeproj -scheme SP2P \
  -destination 'platform=iOS Simulator,name=iPhone 17' -resultBundlePath build/test.xcresult CODE_SIGNING_ALLOWED=NO
scripts/export-screenshots.sh build/test.xcresult build/screenshots
```

Or open `SP2P.xcodeproj` in Xcode. Point the app at another server with the
launch argument `-SP2PServer http://127.0.0.1:8080`. Received files land in
`Documents/Received` (shown as SP2P › Received in the Files app).

Open a link in a booted simulator: `xcrun simctl openurl booted 'sp2p://host/r#code'`.

## Fake states (screenshots)

`-SP2PFakeState <name>` renders a state from fixed data with a fixed clock
(2026-12-16 12:00 UTC, UTC, en_US) and no network:

`01-home`, `02-send-waiting`, `03-send-verify`, `04-receive-preview`,
`05-receive-nondefault-host`, `06-relay-prompt`, `07-receive-progress`,
`08-receive-done`, `09-error-wrong-code`, `10-error-expired`.

`UITests/ScreenshotTests` launches each in light and dark and attaches
`<state>-<light|dark>` screenshots. CI (`.github/workflows/apps-ios.yml`)
uploads them as `screenshots-ios-simulator`.

## TODO

- PhotosPicker for sending photos and videos.
- Owner decisions in `project.yml` comments: `ITSAppUsesNonExemptEncryption`,
  multicast entitlement for mDNS candidates, universal links, signing.
- Background execution: a transfer stops if the app is suspended.
