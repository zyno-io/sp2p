# SP2P for iOS

Native SwiftUI app (iOS 17+, bundle id `io.zyno.sp2p`) over the Go core
(`appcore/`, bound with gomobile). Team ID `VUDU4KEQ99`; simulator builds are unsigned, TestFlight signing is below.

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

## Transfer status

`App/TransferStatus.swift` shows the same stages as the web page: server, peer,
key exchange (with the verification code), connection (TCP and WebRTC attempts,
then the route used) and data (percent, speed over the last 5 s, time left).
`TransferState.step` follows the core's phase, peer and connection events; a
failure marks the stage it happened in. Finished transfers list size, time,
average speed and connection.

## Photos and Files

- **Send photos:** `PhotosPicker` with `.current` encoding sends originals
  (HEIC/HEVC) untranscoded. The picker runs out of process, so no Photos read
  permission or usage string is needed. Each item is copied inside the load
  callback into `tmp/SP2PSend/<uuid>/` (`App/Staging.swift`); the dir is deleted
  when the send finishes, fails or is cancelled, and stale dirs on launch. If any
  item fails to load (for example iCloud-only and offline) the whole send is
  aborted with a notice.
- **Receive:** a single image or video (by UTType of the saved file) gets
  "Save to Photos" (add-only; `NSPhotoLibraryAddUsageDescription`). Any single
  file also gets "Save to Files…" (copy via the document picker). Folders stay in
  Documents/Received, visible in Files. The simulator's Photos library accepts
  adds; permission-denied is only testable by resetting it
  (`xcrun simctl privacy booted revoke photos-add io.zyno.sp2p`).

## Background behavior

iOS suspends the app soon after it leaves the screen, and suspension kills its
sockets. There is no mid-transfer resume, so a transfer cannot survive it.

- **Sharing (waiting for a receiver):** keep SP2P open. If the app is suspended,
  the sender's socket drops; the server keeps the link for 10 minutes without
  its sender (and until the link's own expiry). On return the core's signaling
  link sees the dead socket (immediately, or within about 90 s if it died
  silently, via the ping watchdog), resumes the session and the same link works
  again; the card looks the same, with a brief "Reconnecting" banner
  (`13-send-reconnecting`). No foreground nudge is needed. After more than 10
  minutes in the background the link is gone and the send fails with
  `link_expired`/`link_closed`.
- **Connecting or transferring:** `BackgroundGrace` holds a
  `UIApplication` background task while a transfer is connecting, waiting on an
  approval or relay answer, transferring, or (send) preparing. That is only a
  short grace period (about 30 s). It ends on every other state and when iOS
  expires it. When the app enters the background with a transfer active, a local
  notification is scheduled for just before the grace ends (the app may be
  suspended before any handler runs); it says the transfer is paused and will
  fail unless SP2P is reopened, and is removed when the app returns or the
  transfer ends. If a
  transfer finishes or fails while the app is in the background (within the
  grace), a notice says so. Notification permission is requested the first time
  a transfer goes active, only if undetermined; denied just means no notices.
- **iOS 26+:** `ContinuedProcessing` submits a `BGContinuedProcessingTask` once a
  transfer is connected or moving data (never while preparing or waiting) and the app is in front, so it can keep running with a system
  progress UI. It needs `BGTaskSchedulerPermittedIdentifiers`
  (`io.zyno.sp2p.transfer.*`, in project.yml), fails quietly if the system
  refuses, and falls back to the grace period. Only APIs in the iOS 26 SDK
  (CI uses Xcode 26.3) may be used there. A send is only started this way if a
  receiver joins while the app is in front. The system UI shows only a count and size, never names.
- The screen stays awake (idle timer disabled) while a transfer is active.

## Signing and Universal Links

- **Team:** `DEVELOPMENT_TEAM: VUDU4KEQ99` (project.yml). Bundle id `io.zyno.sp2p` is registered; App Store app ID `6850121172` (https://apps.apple.com/app/id6850121172).
- **Associated Domains:** `App/SP2P.entitlements` holds `applinks:sp2p.io`. Links such as `https://sp2p.io/r#code` open the app via SwiftUI `.onOpenURL` (same path as `sp2p://`, fragment included).
- **Production server flags** (serves the association file; see root README):
  `SP2P_APPLE_APP_IDS=VUDU4KEQ99.io.zyno.sp2p` and `SP2P_APPLE_APP_STORE_ID=6850121172`.
- **Verify:** on a Mac, `swcutil dl -d sp2p.io`; on a device, Settings › Developer › Universal Links diagnostics (needs a signed build with the entitlement).
- **Simulator CI** stays unsigned (`CODE_SIGNING_ALLOWED=NO`); the team setting does not affect it.
- **Device builds and TestFlight:** see [TestFlight releases](#testflight-releases).
- **TODO:** add `com.apple.developer.networking.multicast` to the entitlements once Apple approves it.

## TestFlight releases

`.github/workflows/ios-release.yml` builds a signed App Store IPA and uploads it
to TestFlight (no review submission). Lane: `fastlane/Fastfile` `beta`
(`setup_ci`, App Store Connect API key, read-only `match`, `build_app`,
`upload_to_testflight`). Fastlane is pinned by `Gemfile.lock`.

- **Trigger:** push a tag `ios-vX.Y.Z` or `ios-vX.Y.Z-suffix` (for example
  `ios-v0.2.0`), or run the workflow manually from `main` with a `version`
  input. Both run in the `release` environment (tags `ios-v*` and `main` only).
- **Versions:** `MARKETING_VERSION` is the `X.Y.Z` part (suffix dropped).
  `CURRENT_PROJECT_VERSION` (build number) is `github.run_number + 1000`, which
  is unique and increasing per workflow. Both override `project.yml` through
  xcodebuild settings. If App Store Connect rejects a build number, raise
  `BUILD_NUMBER_OFFSET` in the workflow.
- **Secrets** (`release` environment): `MATCH_GIT_SSH_KEY` (read-only deploy
  key for the match repo), `MATCH_PASSWORD`, `APP_STORE_CONNECT_API_KEY`
  (base64 of JSON with `issuer_id`, `key_id`, `private_key`). The git.s24.dev
  host key is pinned in the workflow.
- **Signing:** `match` runs `readonly: true`, so CI never creates certificates
  or profiles. The profile `match AppStore io.zyno.sp2p` must already exist.
  Every new bundle ID (the App Clip and share extension later) needs its own
  profile, created by someone with write access to the match repo
  (`fastlane match appstore -a <bundle id>`), and must be added to the
  Fastfile's `provisioningProfiles` map.
- **Export compliance:** `ITSAppUsesNonExemptEncryption` is `false` (standard
  encryption only, exempt), so builds are testable without answering the
  export-compliance question.
- **Output:** the IPA and dSYMs are kept as workflow artifacts for 14 days.

## Fake states (screenshots)

`-SP2PFakeState <name>` renders a state from fixed data with a fixed clock
(2026-12-16 12:00 UTC, UTC, en_US) and no network:

`01-home`, `02-send-waiting`, `03-send-verify`, `04-receive-preview`,
`05-receive-nondefault-host`, `06-relay-prompt`, `07-receive-progress`,
`08-receive-done`, `09-error-wrong-code`, `10-error-expired`,
`11-receive-done-photo` (Save to Photos / Save to Files), `12-send-preparing-photos`,
`13-send-reconnecting`, `14-receive-connecting`, `15-send-verifying`,
`16-send-done`, `17-error-connection`.

`UITests/ScreenshotTests` launches each in light and dark and attaches
`<state>-<light|dark>` screenshots. CI (`.github/workflows/apps-ios.yml`)
uploads them as `screenshots-ios-simulator`.

## TODO

- Photos: no Live Photo pairing (only the original HEIC is sent; `.image` is imported before `.movie`), no per-item
  retry when a library item fails to load.
- Multicast entitlement for mDNS candidates: waiting on Apple approval (see `project.yml`).
- `ContinuedProcessing` (iOS 26 `BGContinuedProcessingTask`) is unverified on a device; the simulator cannot run it.
