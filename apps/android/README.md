# SP2P for Android

Kotlin + Jetpack Compose (Material 3). minSdk 29, applicationId `io.zyno.sp2p`.
Send, receive, share target, `sp2p://` deep link. A single received file goes
to MediaStore Downloads (IS_PENDING, written through `SetOutputFD`, published on
success, deleted on failure or cancel). A folder goes to app storage
(`getExternalFilesDir/Received`) and is exported to a tree picked with
OpenDocumentTree. Transfers keep running in the background: a user-initiated
data transfer job on API 34+, a `dataSync` foreground service on API 29-33,
held only while connecting or transferring (never while waiting for a
receiver), with a progress notification (about 1/s) and a Cancel action.
https App Links are a later slice (TODO).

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

## Fake states and screenshots

`FakeState` (`app/.../ui/Fake.kt`) holds deterministic UI states with a fixed
clock (2026-12-16T12:00Z, UTC, en-US): `01-home`, `02-send-waiting`,
`03-send-verify`, `04-receive-preview`, `05-receive-nondefault-host`,
`06-relay-prompt`, `07-receive-progress`, `08-receive-done`,
`09-error-wrong-code`, `10-error-expired`, `11-receive-done-downloads`,
`12-receive-done-folder-export`. They render the same composables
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
