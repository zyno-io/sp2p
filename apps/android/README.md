# SP2P for Android

Kotlin + Jetpack Compose (Material 3). minSdk 29, applicationId `io.zyno.sp2p`.
Send, receive, share target, `sp2p://` deep link, verified https App Links for `sp2p.io/r`. A single received file goes
to MediaStore Downloads (IS_PENDING, written through `SetOutputFD`, published on
success, deleted on failure or cancel). A folder goes to app storage
(`getExternalFilesDir/Received`) and is exported to a tree picked with
OpenDocumentTree. Transfers keep running in the background: a user-initiated
data transfer job on API 34+, a `dataSync` foreground service on API 29-33,
held only while connecting or transferring (never while waiting for a
receiver), with a progress notification (about 1/s) and a Cancel action.

## Layout

| Path | What |
|---|---|
| `core/` | `:core`, Kotlin wrapper over the gomobile AAR (`Sp2pCore`, `Sp2pLink`, `Sp2pTransfer` + `Flow<Sp2pEvent>`) |
| `core/libs/appcore.aar` | Built, gitignored. Create with `scripts/build-core.sh` |
| `app/` | `:app`, Compose UI. `ui/` pure composables, `state/` ViewModel + reducer |
| `gradle/libs.versions.toml` | Every version, pinned |

## Dev loop

```bash
export ANDROID_HOME=~/Library/Android/sdk   # needs an NDK (27.1.12297006), JDK 21, Go
apps/android/scripts/build-core.sh          # AAR + 16 KB alignment check
cd apps/android
./gradlew :app:assembleDebug :core:testDebugUnitTest
./gradlew :app:recordRoborazziDebug         # screenshots
```

Core unit tests are pure Kotlin (event mapping, name handling): the AAR holds
Android `.so` files only, so nothing can load the Go core on the JVM.

## Transfer status

`app/.../ui/TransferStatus.kt` shows the same stages as the web page: server,
peer, key exchange (with the verification code), connection (TCP and WebRTC
attempts, then the route used) and data (percent, speed over the last 5 s, time
left). `TransferUi.step` follows the core's phase, peer and connection events; a
failure marks the stage it happened in. Finished transfers list size, time,
average speed and connection.

## Fake states and screenshots

`FakeState` (`app/.../ui/Fake.kt`) holds deterministic UI states with a fixed
clock (2026-12-16T12:00Z, UTC, en-US): `01-home`, `02-send-waiting`,
`03-send-verify`, `04-receive-preview`, `05-receive-nondefault-host`,
`06-relay-prompt`, `07-receive-progress`, `08-receive-done`,
`09-error-wrong-code`, `10-error-expired`, `11-receive-done-downloads`,
`12-receive-done-folder-export`, `13-receive-connecting`, `14-send-verifying`,
`15-send-done`, `16-error-connection`. They render the same composables
as the real app.

`ScreenshotTest` (Roborazzi, Robolectric) writes light and dark PNGs for phone
and tablet to `app/build/screenshots/<device>/<theme>/<state>.png`. There are
no committed baselines yet, so CI records. On a debug build you can also show
a state on a device: `adb shell am start -n io.zyno.sp2p/io.zyno.sp2p.app.MainActivity --es fake 04-receive-preview`.

## Background transfers

A single process-scoped `TransferHost` owns the live transfer, its events, the
MediaStore session and the keep-alive decision. The ViewModel only observes it,
so Back or swiping from Recents does not stop a transfer the job or foreground
service is holding. A leftover pending Downloads item from a killed process is
purged when the host starts.

Limitations and release notes:

- Nothing is held while a sender waits for a receiver (the plan relies on link
  resume). On API 31+ the job or foreground service can't be started from the
  background, so if a receiver connects while the sender's app is backgrounded,
  the transfer runs unprotected.
- API 35+ limits a `dataSync` foreground service in time; `onTimeout` stops it
  and ends the transfer with an error.
- Play Console: the app needs the foreground-service declaration for the
  `dataSync` type (Policy > App content) before a release can ship.

## Play releases

Push an `android-vX.Y.Z[-suffix]` tag on main. `android-release.yml` runs the unit
tests, builds a bundle signed with the upload key and uploads it to the internal
testing track; it never promotes a release. The bundle is also kept as an
artifact for 14 days. `versionCode` is the workflow run number plus 1000.

Settings on the `release` environment (its tag rules must allow `android-v*`):

| Name | What |
|---|---|
| `ANDROID_UPLOAD_KEYSTORE` | Base64 PKCS#12 keystore with the upload key, alias `upload` |
| `ANDROID_UPLOAD_KEYSTORE_PASSWORD` | Its password |
| `PLAY_SERVICE_ACCOUNT_JSON` | Key of SP2P's own service account, with testing-track access to this app only. Unset: the upload is skipped |
| `PLAY_RELEASE_STATUS` (variable) | `draft` by default, the only status Play accepts until the app is first reviewed. Then `completed` |

Upload the first bundle by hand in Play Console; the API can't do it. Google holds
the app signing key (Play App Signing), so a lost upload key can be reset.

## App Links (https://sp2p.io/r#code)

`AndroidManifest.xml` has an `android:autoVerify="true"` filter for `https://${appLinkHost}/r` (exact
`path`, so `/robots.txt` and `/r/x` do not match), separate from the `sp2p://` filter. The host comes from
`manifestPlaceholders["appLinkHost"]` in `app/build.gradle.kts` (default `sp2p.io`; override with
`-PappLinkHost=...`). Only that host can be verified. Links to self-hosted servers never open the app
directly; use `sp2p://` (the website's "Open in app" button) or paste the link into the app.

Verification needs the server's `/.well-known/assetlinks.json` to list the signing certificate:
run `sp2p-server` with `-android-package io.zyno.sp2p -android-cert-sha256 <SHA-256[,..]>`. Use the
Play App Signing certificate for releases (Play Console > App integrity). For debug builds add the debug
keystore's fingerprint too:

```bash
keytool -list -v -keystore ~/.android/debug.keystore -alias androiddebugkey -storepass android -keypass android | grep SHA256
```

On a device or emulator:

```bash
adb shell pm verify-app-links --re-verify io.zyno.sp2p
adb shell pm get-app-links io.zyno.sp2p     # want: sp2p.io: verified
adb shell am start -a android.intent.action.VIEW -d 'https://sp2p.io/r#<code>'
```
