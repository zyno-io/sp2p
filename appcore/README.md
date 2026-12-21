# appcore

The Go API behind the first-party sp2p apps: the desktop app (Wails, plain Go)
and the mobile apps (gomobile bindings for Swift and Kotlin). **First-party
apps only. No API stability guarantees.** It may import `internal/*`; the apps
import only this package.

## API

| Call | Purpose |
|---|---|
| `CoreVersion()` | Module version (`-X github.com/zyno-io/sp2p/appcore.version=...`, else `dev`) |
| `NewOptions()` | `ServerURL`, `ClientApp` (`desktop`/`ios`/`android`), `ClientVersion`, `CacheDir`, `AllowRelay`, `Parallel`; `SetTransport("auto"\|"tcp"\|"webrtc")` forces a connection lane (tests and diagnostics; invalid value is `invalid_request`) |
| `ParseLink(input, defaultServer)` | https, `sp2p://` and bare `id-seed` links |
| `FetchPreview(opts, link)` | Name, size, folder flag, file count (20 s timeout) |
| `NewPreviewFetch(opts, link)` | Cancellable fetch: `Run()` (once; a second call is `invalid_request`) blocks (call it off the UI thread) and returns the `*Preview`; `Cancel()` from any thread makes `Run` fail with `cancelled`. `FetchPreview` is `NewPreviewFetch(...).Run()` |
| `NewSendRequest()` / `StartSend` | `AddPath`, `AddEntry(name, size, modUnix, Opener)`, `SetName`. `StartSend` returns immediately; walking paths and opening entries happen on the transfer, so `Cancel` stops them and prepare errors arrive through `OnError`/`Await` (only an invalid server URL or an empty/mixed request fail synchronously) |
| `NewReceiveRequest()` / `StartReceive` | `OutputDir`, `MaxBytes` (required for streaming senders), `SetApprovedPreview`, or `SetOutputFD` for a single file (the core owns and closes the fd; the request forgets it) |
| `Transfer` | `Cancel`, `AnswerRelay`, `Approve`, `Await` (Java: `wait` is taken), `Done` |
| `ErrorCode(err)` | Stable code for errors from this package |
| `ErrorDetail(err)` / `Message(code)` | Technical cause for logs or a collapsed "Details" (never the main message) / the user-facing sentence for a code |

The exported surface uses only what gomobile can bind: signed ints, `float64`,
`bool`, `string`, `[]byte`, `error`, exported struct pointers and interfaces
over those types.

## Threading

Every `Listener` call comes from one dedicated goroutine, in order, never
concurrently, never under a core lock. `OnComplete` or `OnError` is last and
nothing is delivered after it. Progress is coalesced to about 10 per second.
`Await` returns when the transfer ends and does **not** wait for callback
delivery: the final callback (same result) may arrive slightly after `Await`
returns, so awaiting from a callback or coroutine is safe. `Cancel`,
`Approve` and `AnswerRelay` are safe from any goroutine and are no-ops when
nothing is pending or after completion. `OnRelayPromptClosed` tells the app to
dismiss a relay prompt that was withdrawn without an answer.

## Receive gate

The app fetches the preview (`FetchPreview`), shows it to the user, and passes
what was shown with `SetApprovedPreview`. The core does not use one it fetched itself: without an approved preview
it only does a best-effort fetch to fail fast on a wrong code (`preview_invalid`),
and always asks. If `FetchPreview` returns `preview_invalid` the code is wrong:
don't call `StartReceive`. An approved preview must come from `FetchPreview` for
the same link; a hand-built one, or one for another link, counts as absent.
If the sender's name differs only in how the preview cleans it (for example
`sp2p send .`, or characters sanitizing changes) the user is asked instead of
the transfer being rejected.
If the sender's metadata matches that preview exactly (name as the receiver
will save it, size, folder flag; file count when both sides know it) the
transfer starts without asking and is capped at the preview size. A mismatch
fails with `transfer_details_changed`. With no approved preview, or for a
streaming sender (size unknown, reported as `-1`), the listener gets
`OnApprovalNeeded` and the app calls `Approve(true|false)`; a decline fails
with `declined`. Streaming senders are never auto-approved and require
`MaxBytes > 0`. Senders on the legacy v2 protocol are refused with `protocol`
before any of this, because their sizes are not enforced.

The receiver does not auto-rejoin when the sender drops during pairing (the
browser receiver does); apps may add it later.

## Phases (`OnPhase`)

`connecting`, `registered`, `peer_joined`, `key_exchange`, `p2p_connecting`,
`p2p_connected`, `awaiting_approval`, `transferring`, `done`.

Phases are **not linear**. On a receive, `transferring` can arrive before
`awaiting_approval`, and `awaiting_approval` is also reported when the
transfer is auto-approved. Drive the UI from the events (`OnApprovalNeeded`,
`OnMetadata`, `OnProgress`, `OnConnection`, `OnComplete`, `OnError`), not from
`OnPhase`, which is only for diagnostics.

## Connection and update events

`OnConnection(method, state, relayed, detail)`: `method` is a stable token,
`tcp` or `webrtc` (never parse `detail`, which is a display string such as
`Direct TCP` or an error text and may change). `state` is `trying`,
`connected`, `failed`, `skipped` or `selected`. `connected` is per-method
progress: a method that loses the race can still report `connected` after the
winner is chosen. `selected` is sent once per transfer and is the authoritative
route in use; drive "which method / relayed?" from it. `relayed` is true only on
`connected` and `selected` events whose route goes through a TURN relay.

Relay detection: for WebRTC it is read once from the selected ICE candidate
pair when the data channel opens (relayed if either candidate is of type
`relay`). It is not re-read if ICE later switches pairs, and TCP is never
relayed, so a path that changes route after connecting is not reflected.

An `sp2p://` link maps to https, except a loopback host (`localhost`,
`127.0.0.1`, `::1`), which maps to http. `Link.AppURL` in `internal/link`
returns false for a link that scheme mapping cannot represent.

`OnLinkExpiry(expiresAtMs)` follows each `OnLink` on a send with the link's
deadline in Unix milliseconds on the device clock (measured against the
server's clock, so skew does not matter). The deadline is fixed for the life of
the link, re-arms included. It is not sent when the server gives no expiry
(servers before resumable links). When the link lapses, the send ends with
`link_expired`.

`OnUpdateAvailable(latestVersion)` fires when the server reports a newer
version than `Options.ClientVersion` (never with an empty `ClientVersion`).

## Error codes

`invalid_link`, `invalid_request`, `sender_offline`, `preview_unavailable`,
`preview_invalid` (likely a wrong code), `link_expired`, `link_closed`,
`declined` (the local user declined), `peer_declined`, `peer_left`,
`wrong_code` (key confirmation or candidate authentication failed),
`transfer_details_changed`, `relay_denied`, `too_large`, `cancelled`,
`network`, `storage` (a local file couldn't be read or written: disk full,
permissions, name taken), `protocol`, `internal`.

`err.Error()` and `OnError`'s `message` are user-facing sentences that can be
shown as they are (`Message(code)` gives a code's sentence). A few causes get a
more specific sentence, for example a version mismatch or an older sender. The
technical cause is separate: `ErrorDetail(err)` and `OnError`'s `detail`, for
logs or a collapsed "Details" disclosure. Neither ever contains the seed.

## Build

```bash
scripts/apps/build-xcframework.sh [version]   # build/apps/Appcore.xcframework (macOS + Xcode)
scripts/apps/build-aar.sh [version]           # build/apps/appcore.aar (Android SDK + NDK + JDK)
```

Both need CGO. gomobile and gobind are pinned by the separate module in
`scripts/apps/bind` (so the CLI and server `go.mod` never depend on
`golang.org/x/mobile`); the scripts install gobind into a temp directory and
bind from that module, writing nothing outside the repo and the temp dir. The AAR script links with
`-checklinkname=0` (a pion dependency uses `//go:linkname` into `net`) and
forces 16 KB page alignment, then verifies it for arm64-v8a and x86_64.
