# Changelog

All notable changes to SP2P are documented here.

This project uses [Semantic Versioning](https://semver.org/). During early development (0.x), minor versions may contain breaking changes.

## [Unreleased]

## [0.10.4] - 2026-12-24

### Added

- The privacy policy is now a page at [sp2p.io/privacy](https://sp2p.io/privacy). It also covers the SP2P apps and says how long information is kept. Self-hosted servers don't serve it.

## [0.10.3] - 2026-12-23

### Changed

- New icon for the website and desktop app, in the colors of the redesigned site.

### Fixed

- Cancelling a transfer now tells the other side. It used to see a dropped connection, reported as "Something went wrong" or a network problem depending on timing; it now says the other side cancelled. This works in both directions, over TCP and WebRTC, and an older peer understands it too. If the other side fails, for example because its disk is full, you are told so. A connection that drops without a cancel is reported as the other side disconnecting.
- The command line no longer prints an error twice on one line.
- A transfer with the right code could occasionally fail with "Key confirmation failed — wrong code?" when the other side ran a version before 0.10.0: that version could lose its server connection just as the two sides connected directly, and this side then dropped the direct connection. It is now kept. "Wrong code" is now reported only when the code really is wrong.

## [0.10.2] - 2026-12-22

### Changed

- The receive page links to Google Play only when the server runs with the new `-android-play-listing` flag (`SP2P_ANDROID_PLAY_LISTING`). Before, setting `-android-package` for App Links was enough, which showed a dead link while the app was not public.

## [0.10.1] - 2026-12-22

### Added

- Add a `GET /api/desktop/update?os=darwin|windows` server endpoint that returns the latest published desktop release (version, download URL and SHA-256) for the desktop app's update check. The server caches GitHub's release data, so clients never call the GitHub API directly.

## [0.10.0] - 2026-12-21

### Added

- `sp2p receive`, `rsync recv` and `tunnel connect` accept a full share link (`https://HOST/r#CODE`, `sp2p://HOST/r#CODE`, or `sp2p://HOST/r?c=CODE`) as well as a bare code. The link names the server for that run; a conflicting `-server`, `SP2P_SERVER` or config-file server is an error, while the built-in default server yields to the link. An `sp2p://` link to a loopback host (`localhost`, `127.0.0.1`, `::1`) uses plain http, so local development servers work through the URL scheme; every other `sp2p://` host stays https.

### Fixed

- Fix direct transfers that could fail with "connection reset" under load. When the TCP connection won the race against WebRTC, cancelling the WebRTC attempt mid-message could close the sender's signaling connection, and the receiver then dropped the connection both sides had just chosen. A signaling write that is already in progress now finishes, and one that stalls is abandoned after 10 seconds.

## [0.9.0] - 2026-12-16

### Added

- Add server support for resumable sender links: the server issues a signed resume token, keeps a waiting session for a grace period (`-sender-grace`, default 10m) after the sender's socket drops, and lets the sender reclaim the same session ID, including after a server restart (the signing key lives in `<config-dir>/resume.key`). Links expire after `-link-ttl` (default 24h). Also adds application-level `ping`/`pong` and `close` signaling messages, a rate limit on `/api/file-info/`, and closes sockets with a restart status on SIGTERM. The browser and CLI senders use it; the signaling protocol version is unchanged and old clients behave as before.
  - **Server operators:** persist the config directory (`/config` in the container images), or set `SP2P_RESUME_KEY`. Otherwise every restart or redeploy creates a new key and invalidates outstanding resume tokens.
- Keep a CLI sender's share link working while it waits for a receiver: `sp2p send`, `rsync send` and tunnel hosts resume the same session after signaling drops, server restarts and deploys, and laptop sleep, with a status line (and a `signaling` JSON event) for each change. Ctrl-C ends the link. CLI receivers (`sp2p receive`, rsync and tunnel joiners) retry while the sender is reconnecting. Older servers behave as before.
- The browser sender keeps its link across brief disconnects, detects a silently dead connection, and shows when the link expires. A browser receiver waits while the sender reconnects. Completing the transfer or closing the tab closes the link.
- If a receiver disconnects or fails to pair before the transfer starts, the browser sender keeps the same link and waits for another receiver (up to five times), including when the receiver declines the relay, so a stray or failed joiner no longer burns the link. A browser receiver paired with a browser sender reconnects automatically when its pairing drops.

### Fixed

- Keep a waiting sender's session alive for as long as its signaling connection answers the server's keepalive pings, up to the one-hour session limit. Before, a sender that sent no messages was removed after five minutes, and the link stopped working.
- Let the browser sender wait up to an hour for a receiver, matching the session limit, instead of giving up after five minutes.

## [0.8.2] - 2026-12-08

### Added

- Add `sp2p send -stream` to send a folder or multiple paths as an archive without scanning the total size first. Streamed archives use the same automatic connection settings as large transfers. The receiver verifies the final byte count and SHA-256 before publishing the output.

### Fixed

- Use the same file list and TAR headers to calculate and send CLI folder archives. Files added after the scan no longer cause a late size mismatch, and the sender identifies files that change size before or during reading.
- Fix the WinGet validation dry run so it finds the Windows installers attached to a release.

## [0.8.1] - 2026-12-08

### Fixed

- Send WebRTC offers and answers after a bounded ICE gathering window so an unresponsive STUN resolver cannot hold up direct transfers. Both peers retain early ICE candidates until they have the remote description, and the CLI keeps accepting candidates until the data channel opens.
- Suppress PowerShell's progress meter while the bootstrap script downloads SP2P to avoid slowing the download.

## [0.8.0] - 2026-12-07

### Security

- New file, tunnel, and rsync sessions use hybrid X25519 + ML-KEM-768 with 256-bit link secrets. Updated receivers still open older links. Use the sender's legacy crypto option for an older receiver.

### Fixed

- `sp2p rsync` and `sp2p tunnel` no longer occasionally fail on both sides after a complete transfer with `success status before stream FIN completion` / `connection reset by peer` (often shown as `context canceled`). A peer could send its final status before acknowledging the other side's FIN; the acknowledgment now always goes first.
- The CLI now sends much smaller WebRTC descriptions by dropping duplicate RTCP-component candidates and redundant IPv6 privacy addresses. This keeps parallel WebRTC lanes under the 12 KiB description limit on hosts with many addresses.
- Raise the archive limit from 100,000 to 1,000,000 entries for CLI extraction and browser sends.

## [0.7.7] - 2026-11-28

Server-only release (`v0.7.7-server`). The CLI fixes listed under Unreleased ship in the next CLI release.

### Added

- Add a [Privacy Policy](https://github.com/zyno-io/sp2p/blob/main/PRIVACY.md) and [Terms of Service](https://github.com/zyno-io/sp2p/blob/main/TERMS.md) for the public sp2p.io service. The site footer links them on sp2p.io only; self-hosted servers don't show them.

### Changed

- The agent skill served at `/.well-known/agent-skills/` removes only the files its remote job created during cleanup, instead of `rm -rf` on the job folder.

## [0.7.6] - 2026-11-26

### Added

- Add an [Agent Skill](https://agentskills.io) at `plugins/sp2p/skills/sp2p/SKILL.md` so coding agents (Claude Code, Codex, Cursor, OpenCode, Copilot, …) know when to reach for sp2p and how to handle codes, events, and relay prompts. Install with `npx skills add https://sp2p.io` or `npx skills add zyno-io/sp2p`. The server also serves the skill at `/.well-known/agent-skills/` with its own URL substituted, so `npx skills add https://<server>` works for self-hosted servers. The repo is also a Claude Code plugin marketplace (`/plugin marketplace add zyno-io/sp2p`).

## [0.7.5] - 2026-11-18

### Added

- Add Open Graph and Twitter card tags, with a share image, to the send and receive pages so shared links unfurl with a preview. The image and page URLs use the server's `--base-url`.

### Fixed

- Serve the HTML page instead of the shell bootstrap script to link-preview crawlers (Slackbot, facebookexternalhit, Discordbot, WhatsApp, Teams, …) that request `/` or `/r` without `text/html` in `Accept`.

### Security

- Put a request-size gate in front of the deployment sidecar's webhook, restoring the 4 KiB body limit that sp2p enforced before 0.7.4. The tunnel now reaches only the gate, which rejects larger bodies and slow clients; webhook moves to a private internal network. Reinstall the sidecar to apply it (see `docs/deployment.md`).

## [0.7.4] - 2026-11-17

### Removed

- Remove the server's `-deploy-webhook-url` flag (`SP2P_DEPLOY_WEBHOOK_URL`) and its `/hooks/sp2p-deploy` forwarding route. The tunnel connector or reverse proxy now routes the hook path to the deployment sidecar directly over a Docker network, and the sidecar is memory-capped because the server's 4 KiB limit no longer applies. Clear the variable from production configuration.

### Changed

- Run the release workflow's Extended checks job in parallel instead of as a gate, so publishing and deployment no longer wait for it. A failed or missing Extended checks run still marks the release run red.

## [0.7.3] - 2026-11-17

### Changed

- Redesign the website's send and receive pages. Add a plain-language Security section, per-platform Install tabs and curl/wget/PowerShell switchers that preselect the visitor's OS and architecture, a Linux amd64/arm64 switch for the download and package commands, AUR/WinGet/Chocolatey install commands, light and dark themes, and self-hosted fonts.

### Fixed

- Use the published `sp2p_amd64.rpm` and `sp2p_amd64.apk` package names in install instructions; the documented `x86_64` names do not exist in releases.
- Fill in the receive page's terminal commands even when the encrypted file preview is unavailable.

## [0.7.2] - 2026-11-17

### Changed

- Deploy published server images through an authenticated HTTPS sidecar, keeping SSH private to Tailscale. Add a manual deploy-and-smoke workflow for existing releases.
- Optionally forward the deployment endpoint through the server's existing HTTPS listener, with a fixed path and 4 KiB request limit. Docker access remains in the separate sidecar.

## [0.7.1] - 2026-11-16

### Fixed

- Clear the sender terminal’s AI Agent prompt together with the share panel when the receiver joins, so it does not remain above connection status or transfer progress. Preserve the full prompt at narrow terminal widths and while showing a QR code.
- Keep waiting when GitHub temporarily returns an empty workflow listing to the release gate, and stabilize the Windows test TURN statistics writer check.
- Supply local STUN discovery for WebKit and cross-engine tests, preserving browser privacy settings while avoiding reliance on public STUN availability or mDNS resolution.

### Changed

- Refresh Go and frontend dependencies, CI actions, and build images. Use Go 1.27.4 and Node 26 for builds; retain the patched ICE fork pending its upstream connection fix.

## [0.7.0] - 2026-10-01

### Fixed

- When a direct connection failed and one side allowed the TURN relay while the other declined, the side that allowed it never learned the peer had declined: it still allocated a relay connection and then failed on a plain 15s (web) / 30s (CLI) timeout or a misleading "peer disconnected" message, instead of a clear "peer declined the relay" error. Relay consent is now split into two signaling stages (asking, then deciding) so a side never treats "the peer is asking" as "the peer agreed," and reports the peer's actual decision — decline, "couldn't be asked," or timeout — promptly and accurately. Fully compatible with peers on 0.6.2 or earlier. See [testing](https://github.com/zyno-io/sp2p/blob/v0.7.0/docs/testing.md#consent-controls).
- A received tar archive entry with an absolute POSIX-style path (e.g. `/etc/passwd`) was silently accepted on a Windows receiver instead of being rejected, because `filepath.IsAbs` requires a Windows volume name to consider a path absolute. Not an exploitable path traversal (the destination-prefix check still held), but Windows now rejects these entries like every other platform.
- On Windows, `--status-file` could be left stale: replacing the status file failed while another process had it open for reading, and the final result snapshot is written only once. The replacement now retries briefly while a reader holds the file.
- A received tar archive entry named after a Windows reserved device (such as `NUL` or `CON`) or containing a colon is now rejected, so Windows receivers can't silently discard or redirect file data.
- A CLI sending to Safari/WebKit on a Mac with two network interfaces on the same subnet often ended up with fewer than 8 parallel WebRTC connections (as few as 3), making transfers slower. The CLI's WebRTC library kept retrying one connection path whose replies came back from the other interface instead of switching to a working one. sp2p now builds against a patched pion/ice ([pion/ice#1021](https://github.com/pion/ice/pull/1021)) until the fix is released upstream.
- Unix tunnel endpoints (`unix://...`) now fail with a clear "unsupported on native Windows; use TCP or WSL" error on Windows instead of an unrelated, confusing "must be an absolute unix:///path" parse error.

### Added

- CI now runs the Go test suite natively on Windows and CLI↔Microsoft Edge browser interop against a Windows-built CLI, so Windows-specific bugs surface in CI. See [testing](https://github.com/zyno-io/sp2p/blob/v0.7.0/docs/testing.md#windows-native-cli-and-edge).
- Homebrew, Scoop, AUR, and Chocolatey package manifests are now rendered by a shared script (`scripts/packaging/render.sh`) and validated in CI — rendered, installed, and (where applicable) audited on their native platform, plus a dry-run WinGet manifest check — on every packaging-related PR and after every release, without ever publishing. See [testing](https://github.com/zyno-io/sp2p/blob/v0.7.0/docs/testing.md#packaging-validation).
- Each full release is now smoke-tested against production sp2p.io right after deploy: a real CLI→browser (64 MiB, 8 WebRTC lanes) and browser→browser (8 MiB) transfer, using the release's own checksum-verified CLI, with relay denied so only a direct path can succeed. See [testing](https://github.com/zyno-io/sp2p/blob/v0.7.0/docs/testing.md#production-smoke-test).
- Parallel-WebRTC lane setup now records per-lane diagnostics (an address-free connection/ICE/DTLS/DataChannel trace, and why a lane was lost — timeout, EOF, closed, mismatch, or error) instead of silently dropping a lane. The CLI emits a `parallel_lanes` JSON event and, with `-v`, a human-readable summary; the browser logs one console line. Never includes IPs, ports, ICE credentials, SDP, or transfer codes. A manual-dispatch-only `lanes-stress` CI workflow repeats CLI↔Chromium parallel-lane setup, including under CPU contention, to chase rare shortfalls using this new diagnostic surface. See [parallel-webrtc.md](https://github.com/zyno-io/sp2p/blob/v0.7.0/docs/parallel-webrtc.md#failure-diagnostics) and [testing](https://github.com/zyno-io/sp2p/blob/v0.7.0/docs/testing.md#lane-diagnostics-stress).

### Changed

- Slower CI checks now run after each merge to main and weekly instead of nightly, and releases require them to pass on the tagged commit.

## [0.6.2] - 2026-09-28

### Fixed

- CLI transfers over a TURN relay no longer leave a relay allocation held for up to 10 minutes after finishing. The CLI could exit before a connection had released its allocation; closing now waits for the release.

### Added

- CI now proves a real relay-only WebRTC transfer end to end — 8 parallel lanes, exact TURN allocation accounting, leaked-allocation detection, and graceful degradation under a per-session TURN quota — using a CI-only TURN relay server and a firewalled network namespace that blocks direct connectivity. See [testing](https://github.com/zyno-io/sp2p/blob/v0.6.2/docs/testing.md#turn-relay-relay-only-suite).

## [0.6.1] - 2026-09-27

### Fixed

- Browser receivers no longer intermittently fail to connect to a CLI sender. If the CLI's WebRTC offer arrived before the browser had finished deriving session keys, the browser dropped it, and both sides failed after 15 seconds with "Could not establish P2P connection". This was more likely on slower machines and in Firefox and Safari. Early negotiation messages are now held until the browser is ready.

### Changed

- The example coturn configuration raises `user-quota` from 8 to 32, because a relayed 8-connection transfer needs about 16 allocations.
- Package publishing must be run from the release tag, and it validates each asset's checksum before publishing.

### Added

- CI now tests every browser/CLI pairing against the previous release, runs transfers over a simulated 150 ms network with loss, and covers Firefox and WebKit. See [testing](https://github.com/zyno-io/sp2p/blob/v0.6.1/docs/testing.md).

## [0.6.0] - 2026-09-25

### Upgrade notes

- No configuration changes are required. Updated peers negotiate up to eight WebRTC connections; peers still on 0.5.0 keep four, in either direction. Browser↔browser transfers benefit as soon as the site is updated. Released receivers also get the socket-buffer improvement when the sender is updated.

### Performance

- Offers from Chromium- and WebKit-based browsers now include a video section that never carries media. Chrome then uses 1 MiB receive / 256 KiB send UDP socket buffers instead of 64 KiB, which avoids receiver burst drops and slow SCTP recovery at high RTT. The CLI adds the same section when it sends to a browser. Firefox senders and CLI↔CLI transfers are unchanged. With 150 ms of added delay, measured browser↔browser whole-file rates rose from about 4–5.5 MB/s to 8–10 MB/s, or 11–12 MB/s with more CPU on the remote browser. See [the high-RTT investigation](https://github.com/zyno-io/sp2p/blob/v0.6.0/docs/browser-high-rtt.md).
- Negotiate up to eight authenticated WebRTC connections, up from four, for large browser and CLI transfers. The encrypted setup `hello` carries the larger request in an optional `max` field that older peers ignore. See [parallel WebRTC negotiation](https://github.com/zyno-io/sp2p/blob/v0.6.0/docs/parallel-webrtc.md).

### Added

- WAN test tooling: an experiment bundle builder, a numeric JSONL summarizer, per-connection native statistics, and the option to substitute the bundle on only the sender or receiver for mixed-version runs.

## [0.5.0] - 2026-09-21

### Upgrade notes

- Upgrade clients and servers independently. Transfer compatibility is automatic: updated peers use v3 together, and mixed 0.4.0/0.5.0 peers use v2, through either server version. No protocol flag or browser checkbox is required. Transcript-bound capabilities prevent signaling tampering from silently downgrading updated peers. Legacy compatibility warns without prompting, has fewer protections, and disables parallel TCP. See [protocol compatibility](README.md#protocol-compatibility-and-staged-upgrades).
- Configure explicit trusted proxy IPs/CIDRs when using `-trust-proxy`, and make container `/config` mounts writable by UID/GID 65532. Review [proxy, container, and relay migration](README.md#proxy-container-and-relay-migration) before rollout.
- Receive and archive-expansion limits default to 1 TiB each; zero selects the finite default. Browser memory downloads are capped at 256 MiB. Archive destinations must not already exist; extraction no longer merges into existing directories.
- Bootstrap verifies matching-release checksums by default without requiring `gh`. The bootstrap-only `--insecure-skip-checksum` flag is an explicit first-argument opt-out that warns before running unchecked downloaded code.
- Rsync uses the implementation installed on each macOS or Linux peer. Apple's built-in openrsync and historical macOS rsync 2.6.9 are supported without a Homebrew replacement. Options, metadata behavior, cross-version interoperability, and rsync security fixes depend on the installed implementations; this does not guarantee every historical patch level or option combination. On Windows, run both SP2P and rsync inside WSL because the native Windows adapter remains unsupported. Rsync and tunnel streams require updated authenticated-v3 CLI peers and do not fall back to legacy file-transfer mode.

### Added

- Add authenticated full-duplex streams with directional EOF, bounded flow control, and terminal acknowledgements over direct TCP, WebRTC, or an explicitly authorized encrypted relay.
- Add `sp2p rsync send|recv` for one-use incremental synchronization through an automatically configured installed rsync transport. The sender always creates the code; either peer can select exact rsync arguments, and `--rsync-binary` selects a specific executable. Upstream rsync uses `RSYNC_CONNECT_PROG`; Apple openrsync uses a fixed local `-e` helper without SSH or peer-selected remote commands.
- Add `sp2p tunnel serve|connect` for one fixed TCP or Unix target and one local TCP or Unix listener, including mixed endpoint types and duplex stdin/stdout. Each code accepts one connection.
- Add four homepage usage tabs for AI agents, rsync, tunnels, and installation, with current-server commands, accessible keyboard navigation, and copy controls.
- Extend JSON schema 1 stream events with service/mode context, endpoint readiness, bidirectional byte counters, base64-exact rsync subprocess output, and private status snapshots.
- Expand the agent guide, README, manual, and discovery index with files, archives, pipes, both rsync option-selection modes, TCP/Unix/mixed/stdio tunnels, relay consent, and terminal completion guidance.

### Changed

- Update Go, Node.js, Go modules, web dependencies, GitHub Actions, and GoReleaser to their latest mutually compatible releases, and group future Dependabot updates by ecosystem.

### Fixed

- Keep zero-install command text readable in the dark homepage theme.
- Keep browser-to-browser receive progress responsive on slow transfers.
- Show one capability-appropriate browser receive action, restore its normal font weight, and timestamp browser diagnostic logs.
- Remove one-use receive commands when a browser starts receiving, clear sender waiting text during active transfers, and display WebRTC negotiation stages and the selected direct/relay path.
- Remove the sender's one-use share commands as soon as a receiver joins, before WebRTC negotiation finishes.
- Publish fresh signed artifacts on re-release and use curated changelog notes without generated author mentions or contributor announcements.

### Security and correctness

- Negotiate transfer v3 between updated peers: authenticate transport candidates for CLI and browser peers, authenticate sender selection, bound confirmation, continuously drain controls, and enforce bounded receive credits (16 frames by default; 64 small frames with an explicit supported grant). Unauthenticated signaling client-type hints cannot bypass candidate authentication. Automatic v2 compatibility preserves updated peers' local decoding, queue, quota, and output protections, without claiming v3-only protections or repairs to old peers.
- Start receiver key confirmation immediately after authenticated sender selection, preventing large auto-mode transfers from timing out when WebRTC connects but TCP is unavailable.
- Drain parallel-transfer controls only into the remaining pending-queue capacity, so valid credit bursts followed by Heartbeat and Complete do not fail the connection.
- Bound decompression, browser queues, signaling admission/traffic, reassembly, decoded receive bytes, and archive expansion. Receive/extraction default to 1 TiB each; browser memory downloads are limited to 256 MiB.
- Finalize verified output before acknowledging; abort failed browser writes, publish archive wrappers atomically without replacement, and retain committed output after acknowledgement loss.
- Coalesce tiny browser receive chunks into bounded owned blocks, keep healthy idle stdin/finalization alive without stale socket deadlines, and bound final FinAck waits to five seconds. Cancel blocked browser buffer drains immediately on peer failure.
- Require trusted proxy IPs/CIDRs, cache/rate-limit TURN issuance, bound TTL, and provide an operator relay-policy example.
- Preserve long or Unicode TAR paths with PAX headers and calculate exact archive sizes. CLI and browser receivers accept inaccurate legacy v2 archive size estimates while retaining local quotas and final byte-count, chunk-count, and SHA-256 verification; v3 archives and v2 regular files still require exact declared sizes.
- Escape terminal control characters and apply HTML security headers consistently.
- Update Go to 1.26.8 and `golang.org/x/crypto` to 0.56.0, pin container images, GitHub Actions, and release-tool downloads, run containers without root, and configure final release-artifact attestations for optional independent verification.
- Check bootstrap archives against the matching release's SHA-256 manifest before extraction using standard OS tools, without requiring GitHub CLI (`gh`). Bootstrap trusts GitHub's HTTPS release channel; it does not independently verify signer identity.
- Fall back to OpenSSL for shell bootstrap SHA-256 checks when neither `sha256sum` nor `shasum` is installed; by default, refuse execution if no verifier is available or hashing fails.
- Add the explicit bootstrap-only `--insecure-skip-checksum` flag to shell and PowerShell. As the first bootstrap argument it skips manifest/hash checks, warns on stderr, and is not forwarded to the CLI; normal invocations still verify checksums.
- Correct the documented web/bootstrap endpoint trust model and add security regressions, fuzz coverage, race/static checks, and full browser CI.

### Performance

- Negotiate up to four independently authenticated WebRTC connections for large browser/browser and browser/CLI transfers, with shared credits, bounded reassembly, per-lane keys, availability-based scheduling, and compatibility fallback. CLI `-parallel 1` keeps one connection; existing parallel TCP behavior is unchanged.
- Sample aggregate browser UDP socket-discard and network-byte counters across active connections without logging peer addresses. Add opt-in, hash-verified 500 MB WAN tests and a separate raw WebRTC control; experimental fixed queue/message-size tuning is not enabled.
- Negotiate a bounded 4 MiB receive window for updated browser senders while retaining 64 KiB progress updates and automatic compatibility with existing v2/v3 clients. Add sampled transport, credit-wait, crypto, file-read, and disk-write diagnostics to investigate slow connections.
- Stream single browser files with incremental hashing; coalesce archive reads while retaining interactive stdin latency.
- Bound parallel compression to four workers, give each parallel stream its own write worker, and decrypt owned frame payloads in place.
- Close/join partial secondary connections and bound UPnP cleanup, including mappings discovered after transfer teardown.

## [0.4.0] - 2026-09-05

### Added

- JSON Lines CLI output for automation and AI agents with `-format json`, selectable event output via `-event-output`, and private atomic status snapshots via `-status-file`.
- Structured session, progress, relay-consent, and terminal result events; agents can approve or deny relay use through a temporary private response file.
- Agent guides at `/llm` and `/agents.md`, discovery documents at `/llms.txt` and `/llms-full.txt`, and copyable send/receive handoff prompts with self-hosted server guidance.

### Fixed

- Skip sockets, symlinks, and devices before constructing TAR headers so unsupported entries do not abort folder sends.
- Stop the Unix terminal key-reading loop before restoring terminal state and closing its descriptor.
- Cancel pending machine-mode relay prompts when the peer declines, disconnects, or signaling ends, and report relay-wait disconnects promptly.
- Omit secret transfer codes from verbose receive logs.

### Changed

- Decouple package publication from the release workflow; publish packages through a manual workflow that validates the release tag and derives its version.

## [0.3.0] - 2026-08-24

### Fixed

- Reliable large browser transfers by fragmenting encrypted WebRTC frames to the negotiated SCTP message size.
- Ordered completion for parallel TCP transfers, preventing a completion signal from overtaking delayed data.

### Changed

- Updated Go and web dependencies, including Pion WebRTC, Playwright, esbuild, and TypeScript.
- Updated the web build container to Node.js 24.

## [0.2.0] - 2026-03-10

### Added

- Multi-stream parallel transfers
- Protocol v2: heartbeat/cancel frames, signaling closes after P2P established
- Transport selection with TCP preference for large transfers, pipelined sender
- Streaming folder extraction on receive, eliminating 2x disk usage
- Configurable session limits via env vars and flags
- Platform-aware update notifications in CLI

### Fixed

- Chocolatey package metadata (author, title, icon, release notes URL)

## [0.1.1-server] - 2026-03-05

Server-only patch release.

### Added

- Platform-aware release resolution for `/dl/` endpoint

### Fixed

- `SP2P_VERSION` not set in CI snapshot builds
- Server footer now links to repo root instead of release tag

## [0.1.1-cli-windows] - 2026-03-05

Windows CLI patch release.

### Fixed

- Windows `KeyListener.Stop()` deadlock that blocked signaling shutdown

## [0.1.0] - 2026-03-05

Initial public release.

### Added

- End-to-end encrypted peer-to-peer file and folder transfer
- X25519 key exchange with AES-256-GCM stream encryption
- WebRTC and TCP transport with automatic selection
- Browser-to-CLI transfers via web UI
- Signaling server with built-in TURN relay
- CLI with progress bars, seed phrases, and interactive prompts
- Homebrew, Scoop, AUR, Chocolatey, and WinGet packaging
- Man pages for `sp2p` and `sp2p-server`

[0.5.0]: https://github.com/zyno-io/sp2p/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/zyno-io/sp2p/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/zyno-io/sp2p/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/zyno-io/sp2p/compare/v0.1.1-server...v0.2.0
[0.1.1-server]: https://github.com/zyno-io/sp2p/compare/v0.1.1-cli-windows...v0.1.1-server
[0.1.1-cli-windows]: https://github.com/zyno-io/sp2p/compare/v0.1.0...v0.1.1-cli-windows
[0.1.0]: https://github.com/zyno-io/sp2p/releases/tag/v0.1.0
