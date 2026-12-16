# appcore

The Go API behind the first-party sp2p apps: the desktop app (Wails, plain Go)
and the mobile apps (gomobile bindings for Swift and Kotlin). **First-party
apps only. No API stability guarantees.** It may import `internal/*`; the apps
import only this package.

## API

| Call | Purpose |
|---|---|
| `CoreVersion()` | Module version (`-X github.com/zyno-io/sp2p/appcore.version=...`, else `dev`) |
| `NewOptions()` | `ServerURL`, `ClientApp` (`desktop`/`ios`/`android`), `ClientVersion`, `CacheDir`, `AllowRelay`, `Parallel` |
| `ParseLink(input, defaultServer)` | https, `sp2p://` and bare `id-seed` links |
| `FetchPreview(opts, link)` | Name, size, folder flag, file count (20 s timeout) |
| `NewSendRequest()` / `StartSend` | `AddPath`, `AddEntry(name, size, modUnix, Opener)`, `SetName` |
| `NewReceiveRequest()` / `StartReceive` | `OutputDir`, `MaxBytes`, or `SetOutputFD` for a single file |
| `Transfer` | `Cancel`, `AnswerRelay`, `Approve`, `Await` (Java: `wait` is taken), `Done` |
| `ErrorCode(err)` | Stable code for errors from this package |

The exported surface uses only what gomobile can bind: signed ints, `float64`,
`bool`, `string`, `[]byte`, `error`, exported struct pointers and interfaces
over those types.

## Threading

Every `Listener` call comes from one dedicated goroutine, in order, never
concurrently, never under a core lock. `OnComplete` or `OnError` is last;
`Await` returns after it was delivered. Progress is coalesced to about 10 per
second. Do not call `Await` from inside a callback. `Cancel`, `Approve` and
`AnswerRelay` are safe from any goroutine and are no-ops when nothing is
pending or after completion.

## Receive gate

The preview is fetched first (best effort). If the sender's metadata matches
it (display name, size, folder flag; file count when both sides know it), the
transfer starts without asking and the receive is capped at the preview size.
A mismatch fails with `transfer_details_changed`. With no preview to match
(old server, no upload, stream mode) the listener gets `OnApprovalNeeded` and
the app calls `Approve(true|false)`. A decline fails with `declined`.

The receiver does not auto-rejoin when the sender drops during pairing (the
browser receiver does); apps may add it later.

## Phases (`OnPhase`)

`connecting`, `registered`, `peer_joined`, `key_exchange`, `p2p_connecting`,
`p2p_connected`, `awaiting_approval`, `transferring`, `done`.

## Error codes

`invalid_link`, `invalid_request`, `sender_offline`, `preview_unavailable`,
`preview_invalid` (likely a wrong code), `link_expired`, `link_closed`,
`declined` (the local user declined), `peer_declined`,
`transfer_details_changed`, `relay_denied`, `too_large`, `cancelled`,
`network`, `protocol`, `internal`. Messages never contain the seed.

## Build

```bash
scripts/apps/build-xcframework.sh [version]   # build/apps/Appcore.xcframework (macOS + Xcode)
scripts/apps/build-aar.sh [version]           # build/apps/appcore.aar (Android SDK + NDK + JDK)
```

Both need CGO and use the pinned `go tool gomobile`. The AAR script links with
`-checklinkname=0` (a pion dependency uses `//go:linkname` into `net`) and
forces 16 KB page alignment, then verifies it for arm64-v8a and x86_64.
