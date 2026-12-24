# Privacy Policy

Effective: December 23, 2026

This policy covers the public SP2P service at [sp2p.io](https://sp2p.io): the website, the signaling server, the TURN relay, and the one-shot bootstrap scripts. It also covers the SP2P apps for Mac, Windows, iPhone, iPad, and Android, the command-line tool when it uses sp2p.io, and the SP2P agent skill and Claude Code plugin. The service is operated by Signal24 LLC dba Zyno Consulting ("we").

If you run your own SP2P server, this policy doesn't apply to it. Whoever operates that server is responsible for its privacy practices.

## The short version

- Files, folders, streams, and file metadata are end-to-end encrypted between the two peers. The server never receives the keys needed to read them.
- There are no accounts, no analytics, no advertising, and no tracking cookies. The apps contain no analytics, advertising, or crash-reporting code.
- The person you transfer with can see your IP address, because your devices connect to each other directly when they can.
- The server keeps session state in memory only while a transfer is being set up, and its own log messages don't include IP addresses.

## What we can't see

**Your data.** Transfers are encrypted with keys that only the two peers derive, using hybrid X25519 and ML-KEM-768 to derive AES-256-GCM keys. Older links and explicitly classical transfers use X25519 alone. The secret part of the transfer code never reaches the server. Share links keep it in the part of the URL that browsers don't send. When data goes through our TURN relay, the relay only carries ciphertext.

sp2p.io also serves the browser app and the one-shot bootstrap scripts, so this protection depends on that code being the published open-source code. See the [Trust Model](README.md#trust-model). For the strongest guarantee, install the CLI from a release you verify yourself.

**File details.** The sender encrypts the file name, size, type, and file count before giving them to the server, which only stores and serves the encrypted blob. See [Encrypted Metadata Preview](README.md#encrypted-metadata-preview).

## What the service handles

**While a session is active.** To pair two peers, the signaling server keeps the following in memory:

- a random session ID
- each peer's client type (CLI or browser) and protocol version, and for the apps, which app it is (desktop, iOS, or Android)
- for the CLI and the apps, the operating system and CPU architecture, used only to tell them about the latest release for that platform
- timestamps
- the encrypted file metadata described above

This state is removed when either peer disconnects, when the session has had no live connection for five minutes, or one hour after the session started, whichever comes first.

For links created by senders that support resuming, the server keeps the session ID, the encrypted file metadata, the sender's client type, and the IP counters while the sender is connected or reconnecting, until the link expires (24 hours by default, at most 7 days, set by the server's `-link-ttl`). If the sender's connection drops, the server drops the session after a grace period (10 minutes by default, `-sender-grace`). The sender can then re-create the same link ID with its resume token, with no stored state needed on the server, until the link expires. Older clients keep the old behavior: their state is removed when they disconnect and in any case within one hour.

If a sender closes a resumable link, the server keeps only its session ID, in memory, and refuses that link until it expires or the server restarts. These markers do not survive a restart, and under heavy load the server may drop the oldest ones early. The server signs resume tokens with a secret key kept in its config directory (or supplied through `SP2P_RESUME_KEY`); the server does not store the tokens.

The server also keeps the IP addresses of connected peers, and per-IP counters for connections, file previews, relay use, and desktop update checks, to apply rate and abuse limits. Addresses tied to a session are removed with it. Most counters are removed within a few minutes. Relay counters are cleared when the relay is next used, or when the server restarts. All of these are kept only in memory, used for nothing else, and never written to disk or to its logs.

Peers exchange connection candidates through the server so they can connect directly. These include IP addresses and ports, and the server relays them without storing them. The other peer receives your candidates, so it can see your public IP address and may see your local network addresses. Each peer is also told whether the other is using a browser.

**Server logs.** The SP2P server logs operational events, such as a peer connecting or disconnecting, or a session being removed. These events include the session ID, the peer's role, its client type, and which app it is. Its log messages don't include IP addresses, transfer codes, file names, or file contents.

**Aggregate counters.** The server keeps service-wide totals of send attempts and connected sends. It also keeps older totals of completed sends and bytes transferred, which current versions no longer report. These are not linked to any person, session, or IP address.

**TURN relay.** Peers use the relay only if a direct connection fails and both of them agree to it. The relay sees both peers' IP addresses and ports, connection timing, and traffic volume, but only ciphertext. The relay server may log these connection details, along with the session ID that's part of the relay username. We use those logs only to operate the relay and prevent abuse.

**Your browser.** The website stores your light or dark theme choice in your browser's local storage. SP2P itself sets no cookies and loads no third-party scripts, fonts, or trackers. Cloudflare may set strictly necessary security cookies.

## The apps

This section covers what the SP2P apps do on your device. Their transfers work as described above.

**Files you send.** The apps read only the files, folders, photos, and videos that you pick, drop, paste, or share to them. On iPhone and iPad, photos and videos you pick are copied to temporary storage for the transfer. The copies are deleted when the transfer ends, or the next time the app opens if it was interrupted.

**Files you receive.** Received files are saved on your device and stay there until you delete them:

- **Mac and Windows:** your Downloads folder, or a folder you choose.
- **iPhone and iPad:** the SP2P folder in the Files app. Your device backups may include it. The app adds a photo or video to your photo library only when you tap Save to Photos, and it can't see the rest of your library.
- **Android:** your Downloads folder for a single file. Folders, groups of files, and any transfer whose details couldn't be shown before you accepted it are saved in the app's own storage, unless you copy them to another folder. That storage isn't included in Android cloud backups, though some devices may copy it when you move to a new phone. It is deleted when you uninstall the app.

If a transfer fails or is cancelled, the app deletes the partial files. If the app is closed or crashes during a transfer, partial files can stay in the same location, sometimes in a hidden folder, until you delete them.

**Clipboard.** The apps read the clipboard only when you paste. They write a link to it only when you choose to copy one.

**Your local network.** The apps look for a direct route to the other device. This can include finding your device's local addresses and asking your router to open a port during the connection. The apps use this only to connect the two devices.

**Notifications.** The mobile apps may show the progress or result of a transfer. On Android this includes the file name. These notifications are created on your device and don't pass through us.

**Updates.** The desktop app asks sp2p.io for the latest version when it starts and every few hours while it runs. The request includes your operating system and the app's version, and no identifier for you or your device. Updates are downloaded from GitHub.

The mobile apps don't ask for your location, contacts, camera, or microphone.

## How long we keep information

| Information | Kept for |
| --- | --- |
| Session state, IP addresses, and rate-limit counters on the server | In memory only, for the periods described above |
| SP2P server logs (no IP addresses) | Until we next update the server, which replaces them |
| TURN relay logs (may include IP addresses) | Until we replace the relay. There is no fixed schedule |
| Service-wide totals (not linked to anyone) | Indefinitely |

There is no account to delete, and we usually can't tell which log entries relate to you. To ask us to delete relay log entries, email us the approximate time of the transfer and the IP address you used, and we'll delete the entries we can match.

You can stop us from receiving any further information by no longer using sp2p.io or the apps.

On iPhone, iPad, and Android, uninstalling the app deletes everything in its own storage. Files saved to Downloads, your photo library, or another folder stay until you delete them. On Mac and Windows, a downloaded update may remain in the `sp2p-desktop` folder in your user application data folder. It contains no information about you, and you can delete it.

## Security

Connections to sp2p.io use TLS, and transfers are end-to-end encrypted as described above. We limit what we collect so there is little to protect: the server doesn't store files, keys, or transfer codes.

## Service providers

Some providers see standard network information, such as your IP address and request details, under their own privacy policies:

- **Cloudflare** serves sp2p.io and terminates its TLS connections. It sees requests to the website and the signaling messages that pass through it, including the session ID and the connection candidates (IP addresses and ports) peers exchange. It doesn't see transfer contents or readable file metadata. Cloudflare keeps any request logs for its standard retention periods, and we don't configure longer retention.
- **Our hosting provider** runs the server and the TURN relay, and sees the network traffic to them.
- **GitHub** hosts the CLI and desktop app releases, including desktop app updates. The bootstrap scripts and most install instructions download binaries from GitHub. Package managers you choose to install with (such as Homebrew, Scoop, or WinGet), and npm for `npx skills add`, have their own policies.
- **Google** runs public STUN servers (`stun.l.google.com`). Unless sp2p.io provides its own STUN servers, the CLI, the apps, and the browser use Google's to discover their public address for direct connections.
- **Apple and Google** distribute the mobile apps. Depending on your device settings, they may give us crash reports and usage statistics for the app. If you send feedback through TestFlight, we receive what you submit.

We don't sell personal information or logs, and we don't share them for advertising.

## The agent skill and plugin

The SP2P agent skill and Claude Code plugin contain only instructions. They collect nothing themselves. When an agent uses them to run a transfer, the transfer is covered by this policy as described above. Your AI agent's provider has its own privacy terms for the conversation and commands you run.

## Children

The service isn't directed at children under 13, and we don't knowingly collect their personal information.

## Changes

We'll update this page when our practices change and revise the effective date above. The history of this file is public in the [repository](https://github.com/zyno-io/sp2p/commits/main/PRIVACY.md).

## Contact

Questions or requests: **oss@zyno.io**
