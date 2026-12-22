# SP2P desktop (Wails v3)

The SP2P desktop app: a thin Wails v3.1.0 shell around the in-process
[`appcore`](../../appcore/README.md). Status: spike S1 (grows into the Phase 2
MVP). macOS minimum is 13 (forced by Go 1.27's linker). Names: display
"SP2P", bundle ID `io.zyno.sp2p`, executable `sp2p-desktop`, Windows
installer `sp2p-desktop_windows_amd64.exe`.

## Layout

| Path | What |
|---|---|
| `internal/service` | App logic, no UI toolkit. Bound to JS only through the `UI` facade. Tested with `-race` on Linux. |
| `internal/platform` | Downloads dir, free space, reveal in Finder/Explorer. |
| `internal/updater` | In-app auto-update: check, download, verify signature, apply (see Updates). |
| `internal/selftest` | `--selftest`: real transfers through the service in the shipped binary. |
| `main.go`, `native.go`, `intake_*.go`, `report.go` | The shell: window, single instance, OS intents, pickers, clipboard, test report. |
| `frontend/` | Vanilla TS + esbuild. A pure view of the service state. Generated `bindings/` are committed. |
| `build/` | Hand-owned platform assets (Info.plist, entitlements, NSIS script, icons). |
| `scripts/` | `build-macos.sh`, `build-windows.ps1`, `selftest.sh`, and `ci/` helpers. |

The module imports only `appcore` from this repo (non-test code); CI checks it
(`scripts/apps/check-modules.sh apps/desktop`). Only `_test.go` files may import
`internal/server`.

**Never run `wails3 update build-assets`.** It regenerates the Info.plist (doc
types, usage strings, minimum 13.0) and the NSIS script (the template writes the
`sp2p://` command *unquoted*) and would overwrite them. CI asserts the plist keys
and the exact quoted registry command. The Wails Taskfile and `wake` are not
used; the scripts mirror the commands we need.

## Dev loop

```bash
cd apps/desktop
(cd frontend && npm ci && npm run build)          # embedded by //go:embed
go test -race -count=1 ./internal/...             # service layer
go tool wails3 generate bindings -ts -i -d frontend/bindings ./   # macOS (cgo); commit the result
scripts/build-macos.sh 0.1.0-dev                  # bin/SP2P.app (universal, ad-hoc hardened runtime)
scripts/ci/verify-macos-bundle.sh bin/SP2P.app
scripts/selftest.sh                               # selftest vs a local server and the CLI
```

`npm run build:fake` builds `dist-fake/`, which renders fixed states from
`?state=<name>` with no backend; `npx playwright test` screenshots them to
`frontend/test-results/screenshots/{light,dark}/`.

Windows compile check from a Mac:
`GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./... && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags production .`
(Windows builds are CGO-free; macOS builds need CGO for WebKit.)

## Behavior

- Window close quits on both OSes. Shutdown cancels transfers and waits up to 3 s so senders get `close{cancel}` out.
- File intents (Open With, Dock, Send To, Explorer context menu, drop, picker) start sharing immediately; link intents always go preview, then Accept. Receive codes never reach JS: links are opaque IDs, and Paste/Copy/Reveal go by ID.
- Single instance (`io.zyno.sp2p`): a second launch forwards its argv and exits. macOS delivers files and URLs as Apple Events (files arrive once per file and are coalesced: 300 ms quiet, 2 s max). Windows delivers both as argv. The Explorer context-menu verb "Send with SP2P" (files and folders, per user; on Windows 11 under "Show more options") runs `sp2p-desktop.exe --shell-menu "%1"` once per selected item, up to 15 items (Explorer hides the verb above that; use Send To for more). The `--shell-menu` marker only makes those per-item launches coalesce into one send (same 300 ms / 2 s rules); it enables nothing else.
- Keep awake: while any transfer is connecting, awaiting approval, on relay or transferring, the app holds an OS assertion against idle system sleep (macOS IOKit, Windows power request); the display may still sleep. Waiting for a receiver does not hold it. Released when the last transfer ends and on shutdown.
- Server: env `SP2P_SERVER`, else `https://sp2p.io`.
- Argument rules (all OS input is untrusted): flags come only from the process's own `argv[1]` when it starts with `--`; if `argv[1]` starts with `sp2p:` only it is used; at most 8 links and 10 000 paths per batch and 32 open links.

## Test hooks

`SP2P_DESKTOP_TEST_REPORT=<file>` appends one JSON line per event (mode 0600,
write errors ignored). Every line has `event` and `pid`. Events: `start`
(`version`, `argCount`), `frontend_ready`, `intent` (`source`, `links`,
`files`), `link` (`sessionId`, `host`, `status`, `errorCode`), `send` (`id`,
`status`, `items`, `sessionId`), `transfer` (`id`, `kind`, `status`,
`errorCode`). It carries session IDs, counts and statuses only: never codes,
URLs or paths. The leak test checks this.

`--selftest --server URL [--peer sp2p] [--report FILE] [--size 8MiB] [--timeout 5m]`
needs an external `sp2p-server` (it never starts one) and exits 0 when every
case passed. Most cases use auto transport (TCP and WebRTC race); `app-app-tcp` and `app-app-webrtc` force a lane and require it to carry the transfer. The report lists the method and whether the route was relayed.

## Transfer status

Running cards list the same stages as the web page and the mobile apps: server,
peer, key exchange (with the verification code), connection and data. The service
derives `step`, the TCP and WebRTC attempts and the current speed (last 5 s) from
the core's events (`internal/service/progress.go`); the wording is in
`frontend/src/steps.ts`. A transferring card is patched in place, because
progress arrives about ten times a second.

## Updates

The app updates itself in the background; the banner's browser download stays as the fallback.

**How it works.** About 5 s after every launch, then every 6 h while running, the updater asks the default server `GET /api/desktop/update?os=<GOOS>` (version, download URL, SHA-256; no user data, User-Agent `sp2p-desktop/<version>`, 15 s timeout). A strictly newer semver is downloaded (300 MB cap) to `updates/` under the user config dir (`~/Library/Application Support/sp2p-desktop`, `%AppData%\sp2p-desktop`), its SHA-256 is compared with the server's, and the platform verifier runs. Only one update is kept. Download errors retry with backoff (5 min doubling, up to 6 h).

**Trust model.** The server only decides what to download. Nothing is applied until the installer passes a code-signature check done on the user's machine, so a compromised server can at most make the app refuse an update.

- macOS: mount the DMG read-only (`hdiutil attach -nobrowse -readonly -noautoopen -mountrandom`), then `codesign --verify --deep --strict -R='anchor apple generic and certificate leaf[subject.OU] = "VUDU4KEQ99"'` on `SP2P.app`; `CFBundleIdentifier` must equal the running app's and `CFBundleShortVersionString` the expected version. The app is `ditto`-copied to a hidden sibling of the installed bundle (`.SP2P.app.update-<pid>`), re-verified, and swapped in on apply (rename old aside, rename new in, delete old, roll back on error).
- Windows: `Get-AuthenticodeSignature` must report `Valid`, the signer's `O=` or `CN=` must contain `Signal24`, and the file's ProductVersion must equal the expected version. The path goes to PowerShell through an environment variable, never into the script text. Apply runs a hidden, detached PowerShell that waits for the app's PID, runs `<installer> /S` (the per-user NSIS installer, no UAC, no prompts), relaunches `sp2p-desktop.exe` if asked, and deletes the installer.

**UX.** When an update is ready the banner reads "Restart to update". It is disabled, with a hint, while any transfer or share link is live. Quitting (window close, Cmd-Q) with an update ready applies it without relaunching; every quit path goes through Wails' `OnShutdown`, after transfers are cancelled. A verification failure deletes the download, logs it and shows "could not be installed automatically" with the existing Download button.

**Fallbacks (browser download instead).** macOS: the bundle is not writable, is translocated (`/AppTranslocation/`), runs from `/Volumes/`, or is not a bundle. Windows: the exe is not in `%LOCALAPPDATA%\Programs\SP2P`. A failed check never blocks the app.

**Off switches.** Dev builds (`version` is `dev`, empty or not semver) and `SP2P_DESKTOP_NO_UPDATE=1` never check. The selftest returns before the updater exists, and the macOS and Windows launch tests set the variable. Real verification needs published signed releases; the Go tests drive the logic through fake verifier, applier and command-runner interfaces.

## Releasing the desktop app

Desktop releases come from `desktop-vX.Y.Z` tags (`.github/workflows/desktop-release.yml`,
which reuses the `apps-desktop.yml` build jobs). The workflow builds with
`-X main.version=X.Y.Z`, makes `sp2p-desktop_darwin_universal.dmg` and
`sp2p-desktop_windows_amd64.exe`, and creates a **draft** release with
`checksums-desktop.txt`. Builds are unsigned until the signing secrets below exist.

1. `git tag desktop-vX.Y.Z && git push origin desktop-vX.Y.Z` (from the commit to ship).
2. Wait for the "Desktop release" run to finish.
3. Check the draft: three assets, notes, sums.
4. Publish **with `--latest=false`**: `gh release edit desktop-vX.Y.Z --draft=false --latest=false`.
5. Verify `curl -sI https://sp2p.io/dl/sp2p-desktop_darwin_universal.dmg` redirects to the new asset, and that
   `gh api repos/zyno-io/sp2p/releases/latest --jq .tag_name` is still the newest `v*` CLI tag.

**Never let a desktop release become GitHub "Latest".** The CLI's
`releases/latest/download/sp2p_*` fallbacks resolve through Latest and break
if it points at a release without CLI assets. The workflow creates the draft
with `--latest=false` and fails if the release is Latest. Do not publish from
the web UI without unchecking "Set as the latest release".
As a safety net, `desktop-release-guard.yml` runs when a release is published or
edited and, if Latest is a `desktop-v*` tag, makes the newest published `v*` CLI
release Latest again (seconds to a minute of exposure). It is a backstop, not the
publish path; you can also run it by hand from the Actions tab.

Signing reuses the CLI release's setup (`.github/workflows/release.yml`): the
`macos` and `windows` jobs of `apps-desktop.yml` run in the GitHub `release`
environment on release builds only (PR and push runs use no environment), and
read these environment secrets:

| Secret | Purpose |
|---|---|
| `APPLE_CERTIFICATE_P12`, `APPLE_CERTIFICATE_PASSWORD` | Developer ID Application certificate (base64 .p12) and its password |
| `APP_STORE_CONNECT_API_KEY` | Base64 JSON `{issuer_id, key_id, private_key}` for notarization |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | Azure Artifact Signing service principal (account `Signal24`, profile `zc-distribution`) |

macOS: `rcodesign` (same pinned version as the CLI) signs the app with the
hardened runtime, notarizes and staples it, then the DMG is built, signed,
notarized and stapled (`scripts/sign-notarize-macos.sh`). Windows: the
`Azure/artifact-signing-action` signs `sp2p-desktop.exe` before NSIS packs it
(`build-windows.ps1 -Stage exe`, then `-Stage installer`), then the installer.
Each platform skips signing, with a warning, when its secrets are absent, and
the release notes then say the build is unsigned. The signing steps have not
yet run in CI; try them on a `desktop-v0.0.0-rc.1` tag.

## Signing

CI (PR and push) builds an ad-hoc signed bundle with the hardened runtime and an
empty entitlements file (non-sandboxed), and an unsigned Windows exe and
installer; CI asserts exactly that. Release builds sign as described above.
MSIX is not done.

## appcore friction (S1)

Format: symptom; where; shell workaround; proposed fix; owner/status.

- **F1** (FIXED) No stable method tokens or relay flag. `conn.MethodStatus.Method` is a display string (`"Direct TCP"`, `"TCP"`, `"WebRTC"`) and a WebRTC "connected" never says relay. Where: `internal/conn/webrtc.go:296`, `appcore/transfer.go` `OnConnection`. Workaround: map the strings to `tcp`/`webrtc`; relay is not shown. Fix: report a relay flag and stable tokens from `internal/conn` status. Allowed (tiny non-wire plumbing); not done in S1. **Status: Fixed in appcore `9a3dbdf` (stable `tcp`/`webrtc` tokens and a relay flag; relay is read from the selected ICE candidate pair at connect time) and adopted in the service/UI in `4eff21a`.**
- **F2** (FIXED) Receive phases are non-linear: `transferring` fires before `awaiting_approval`, and `awaiting_approval` fires even when auto-approved. Where: `internal/flow/receive.go:409,474`. Workaround: status comes from events (`OnApprovalNeeded`, `OnProgress`), never from `OnPhase`. Fix: README note (allowed), ideally a real approval-only signal. Flagged for a README note. **Status: Fixed (documented) in `1a4ad3a`: appcore README says phases are non-linear and the UI must use events.**
- **F3** (FIXED) `sp2p://` to a loopback host maps to https, so a local test server cannot be previewed through the URL scheme. Where: `internal/link/link.go:153`. Workaround: launch tests assert delivery and parse only (preview fails with `network`); the selftest covers transfers with http links. Fix: http for loopback `sp2p://`? Not allowed (link semantics): flagged for Codex. **Status: Fixed in `55ebad1`: a loopback `sp2p://` host maps to http, so the launch tests now assert a successful preview (`c3d0a44`).**
- **F4** (FIXED) `FetchPreview` cannot be cancelled (fixed 20 s). Where: `appcore/appcore.go:138`. Workaround: a generation counter drops late results for declined, retried or evicted links. Fix: a cancellable variant. Allowed (additive); not done. **Status: Fixed in appcore `cdf9d97` (`NewPreviewFetch` with `Cancel`); the service cancels on decline, dismissal, retry and shutdown and keeps the generation counter as a guard (`4eff21a`).**
- **F5** (FIXED) `StartSend` runs `prepare` synchronously and cannot be cancelled during a large folder walk. Where: `appcore/send.go:78`. Workaround: Start runs outside the service lock; a Cancel is stored and applied when the handle is set. Fix: async prepare with a cancellable context. Allowed (glue); not done. **Status: Fixed in appcore `56736cd` (`StartSend` returns at once; prepare runs on the transfer and honors `Cancel`); the stored-cancel workaround is gone (`4eff21a`).**
- **F6** No link expiry through `Listener`. **Fixed (Phase 2):** `Listener.OnLinkExpiry(expiresAtMs)` follows each `OnLink` (from `flow.LinkExpiryHandler`, fed by `SenderLink.ExpiresAt`); the service stores it as `TransferState.expiresMs` and the Sharing card shows "The link expires today/tomorrow/Fri at 3:45 PM".
- **F7** (FIXED) `OnUpdateAvailable` is dropped. Where: `appcore/transfer.go:243`. Needed for the Phase 2b update banner. Fix: additive listener call. Allowed; not done. **Status: Fixed in appcore `9a3dbdf` (`OnUpdateAvailable`); the service stores the newest version in the snapshot (`4eff21a`), the update banner is done: state events carry `updateAvailable` live, and the banner's Download button calls `Native.OpenUpdate`, which opens `<default server>/dl/<desktop asset>` (the server resolves `desktop-vX.Y.Z` releases).**
- **F8** Streaming senders need `MaxBytes > 0`, so the app must pick a limit. Where: `appcore/receive.go:179`. Workaround: `min(free space - 256 MiB, 1 TiB)`, 64 GiB if free space is unknown, at least 1. Fix: none needed; documented.
- **F9** Messages were raw Go errors (for example a `fetch preview:` prefix). **Fixed (Phase 2):** `appcore` errors carry a user-facing sentence per code (`err.Error()`, `OnError`'s message, `appcore.Message(code)`; a few causes, such as a version mismatch, get a specific one) and a separate technical `detail` (`appcore.ErrorDetail`, `OnError`'s third argument). The service shows the message and puts the detail behind a collapsed "Details" disclosure; its own copy now covers only service codes.
- **F10** (FIXED) `Options.transport` is unexported, so the selftest cannot force the tcp or webrtc lanes. Fix: an additive exported option. Allowed; not done. **Status: Fixed in appcore `cdf9d97` (`Options.SetTransport`); the selftest has `app-app-tcp` and `app-app-webrtc` lane cases (`641bccf`).**
- **F11** There is no shell-usable test server; `_test.go` files import `internal/server` (acceptable). Maybe `appcore/apptest` later.
- **F12** (Wails, not appcore) The webview can forge a file drop and read the clipboard through Wails' own runtime (`WindowFilesDropped` is posted from JS; `Clipboard.Text()` is exposed), so "page script cannot make the app send a path" holds only while no script runs in the webview (CSP, textContent rendering). **Partly fixed (Phase 2):** `runtimeGuard` (`runtimeguard.go`) refuses page-script calls to the Wails runtime's Clipboard and Dialog objects, plus chunked and query-string runtime calls it cannot inspect; the app uses neither object from JS. A forged window drop remains possible if script ever runs in the webview (real macOS drops also pass through the page, so Go cannot tell them apart). A native confirmation before each drop was built and dropped by owner decision (2026-12-20): it cost a click on every drop for a threat that needs script in the webview first. Open With, Dock drops and Send To are OS events or argv and are not forgeable from the page.
- **F13** (CI, macOS) On the GitHub macOS runner, `NSWorkspace.urlsForApplications(toOpen:)` never lists the app for a plain file, even with `public.item` and `public.data` in `LSItemContentTypes`, so the "Install and register" plain-file handler check is a `::warning::`, not a failure. The folder and `sp2p://` handler checks stay strict, and the launch tests still open files through the app. **Resolved (G5, 2026-12-20):** on a real Mac, Finder → Open With → SP2P works for a plain file, yet `urlsForApplications` doesn't list the app there either. The API is not a reliable proxy for Finder, so the check stays a warning by design.
