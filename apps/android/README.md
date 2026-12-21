# SP2P for Android

Kotlin + Jetpack Compose (Material 3). minSdk 29, applicationId `io.zyno.sp2p`.
First slice: send, receive, share target, `sp2p://` deep link. Saves to
app storage (`getExternalFilesDir/Received`); MediaStore export and https App
Links are later slices (marked TODO).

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
`09-error-wrong-code`, `10-error-expired`. They render the same composables
as the real app.

`ScreenshotTest` (Roborazzi, Robolectric) writes light and dark PNGs for phone
and tablet to `app/build/screenshots/<device>/<theme>/<state>.png`. There are
no committed baselines yet, so CI records. On a debug build you can also show
a state on a device: `adb shell am start -n io.zyno.sp2p/io.zyno.sp2p.app.MainActivity --es fake 04-receive-preview`.
