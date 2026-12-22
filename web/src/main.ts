// SPDX-License-Identifier: MIT

// SP2P Web UI — entry point.
// Detects whether this is the send or receive page and initializes accordingly.

import { detectAppPlatform, buildAppLink, appStoreURL, playStoreURL, type AppPlatform } from "./app-link";
import { SignalClient, PROTOCOL_VERSION, Envelope } from "./signal";
import { establishWebRTC, ICEServerConfig, splitIceServers } from "./webrtc";
import {
  RelayConsentWatch,
  raceExit,
  isAborted,
  peerErrorMessage,
  relayWaitingMessage,
  relayTimeoutMessage,
  RELAY_CONSENT_PENDING,
  RELAY_CONSENT_GRANTED,
  RELAY_DENIED_DECLINED,
  RELAY_DENIED_UNAVAILABLE,
} from "./relay-consent";
import { monitorTransfer } from "./diagnostics";
import { confirmDataChannel } from "./handshake";
import { negotiateParallelWebRTC, PARALLEL_MAX_LANES, PARALLEL_MIN_BYTES } from "./webrtc-parallel";
import {
  generateKeyPair,
  exportTransferPublicKey,
  transferProtocol,
  generateKEMKeyPair,
  deriveSenderKeys,
  deriveReceiverKeys,
  generateTransferSeed,
  decodeTransferSeed,
  usesHybrid,
  parseCode,
  EncryptedChannel,
  encryptFileInfo,
  decryptFileInfo,
  bytesToBase64,
  base64ToBytes,
} from "./crypto";
import {
  DataChannelTransport,
  sendFile,
  sendFiles,
  receiveFile,
} from "./transfer";
import {
  $,
  show,
  hide,
  setStepStatus,
  updateProgress,
  formatBytes,
  setupDragDrop,
  downloadBlob,
  showError,
} from "./ui";
import { log } from "./log";
import { createTar, type TarArchive } from "./tar";
import { showQRModal, closeQRModal } from "./qr";
import { ResumableSender, SignalError, type ReconnectState } from "./resumable-sender";

const MULTI_FILE_ARCHIVE_NAME = "sp2p-received-folder.tar";

// A failed pairing re-arms a resumable sender link this many times.
const MAX_REARMS = 5;
// A receiver whose peer's link can be re-armed retries its pairing this often.
const MAX_RECEIVER_RETRIES = 2;
const RECEIVER_RETRY_STATUS = "The connection dropped before the transfer started. Reconnecting…";
// While the sender re-arms, its ID can be briefly absent or still occupied.
const REJOIN_WINDOW_MS = 20_000;
const REJOIN_POLL_MS = 2_000;

// This side's user said no to the relay: retrying would only ask again.
class RelayDeclinedLocallyError extends Error {}
// The peer never answered the relay prompt. A receiver does not rejoin on
// this: the sender would ask its user the same question again.
class RelayDecisionTimeoutError extends Error {}

// The peer refused the relay (relay-denied). reason: "declined" | "unavailable".
class PeerRelayDeclinedError extends Error {
  constructor(message: string, readonly reason: string) { super(message); }
}

// Sender status after a failed pairing, specific to why it failed.
function rearmStatus(err: unknown): string {
  const tail = "Waiting for receiver… Keep this tab open.";
  if (err instanceof PeerRelayDeclinedError) {
    return err.reason === RELAY_DENIED_UNAVAILABLE
      ? `The receiver couldn't use the relay (a CLI receiver can rerun with -allow-relay). ${tail}`
      : `The receiver declined the relay. ${tail}`;
  }
  return `The receiver disconnected before the transfer started. ${tail}`;
}

// Wait for a message type, but also race against server error messages
// and peer disconnection so rejections are surfaced immediately instead
// of degrading to timeouts. Uses a single set of handlers with shared
// cleanup to avoid leaking listeners when one event wins the race.
function waitForWithErrors(
  sigClient: SignalClient,
  type: string,
  timeoutMs = 30000
): Promise<Envelope> {
  if (sigClient.closed) {
    return Promise.reject(new Error(`Connection closed while waiting for ${type}`));
  }
  if (sigClient.peerLeft) return Promise.reject(new Error("Peer disconnected"));
  return new Promise((resolve, reject) => {
    let settled = false;
    const cleanup = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sigClient.removeHandler(type, onMain);
      sigClient.removeHandler("error", onError);
      sigClient.removeHandler("peer-left", onPeerLeft);
      sigClient.removeHandler("_closed", onClose);
      sigClient.removeHandler("_error", onClose);
    };
    const onMain = (env: Envelope) => { cleanup(); resolve(env); };
    const onError = (env: Envelope) => {
      cleanup();
      reject(new SignalError(
        env.payload?.message || env.payload?.code || "Server error",
        env.payload?.code,
        env.payload?.retryAfterMs,
      ));
    };
    const onPeerLeft = () => { cleanup(); reject(new Error("Peer disconnected")); };
    const onClose = () => { cleanup(); reject(new Error(`Connection closed while waiting for ${type}`)); };
    const timer = setTimeout(() => { cleanup(); reject(new Error(`Timeout waiting for ${type}`)); }, timeoutMs);
    sigClient.on(type, onMain);
    sigClient.on("error", onError);
    sigClient.on("peer-left", onPeerLeft);
    sigClient.on("_closed", onClose);
    sigClient.on("_error", onClose);
  });
}

// "3:45 PM", with the date added when the link outlives today.
function formatLinkExpiry(expiresAtMs: number): string {
  const when = new Date(expiresAtMs);
  const time = when.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  if (when.toDateString() === new Date().toDateString()) return time;
  return `${when.toLocaleDateString([], { month: "short", day: "numeric" })}, ${time}`;
}

const SENDER_RECONNECT_LIMIT_MS = 10 * 60 * 1000;
// A just-restarted server hints that unknown sessions may still be restoring;
// a wrong or finished code must not keep the receiver waiting that long.
const NOT_FOUND_RETRY_LIMIT_MS = 90 * 1000;
// An unreachable server is not evidence the sender is coming back.
const CONNECT_RETRY_LIMIT_MS = 60 * 1000;

type JoinWait = "sender" | "lookup" | "network";

// Connect and join. While the sender is reconnecting (its link is held, but
// no one is attached), the server answers with a retryable error and closes
// the socket, so each retry opens a fresh connection and re-sends the join.
//
// With `rejoin`, the receiver is retrying a pairing that just failed: the
// sender is re-arming its link, so the ID may be briefly absent
// (session_not_found) or still occupied by the torn-down pair
// (session_full). Both are retried for REJOIN_WINDOW_MS.
async function connectAndJoin(
  sessionId: string,
  onWaiting: (kind: JoinWait) => void,
  opts: { rejoin?: boolean; cause?: Error } = {},
): Promise<{ client: SignalClient; welcome: Envelope }> {
  const deadline = Date.now() + SENDER_RECONNECT_LIMIT_MS;
  const rejoinDeadline = Date.now() + REJOIN_WINDOW_MS;
  let failureDelay = 2_000;
  let notFoundSince = 0;
  let connectFailSince = 0;
  let sawSenderReconnecting = false;
  const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
  // Connection failures: 60 s unless the sender was seen reconnecting, which
  // proves the link is alive and extends them to the full window.
  const connectFailureExpired = () => {
    connectFailSince ||= Date.now();
    return sawSenderReconnecting
      ? Date.now() >= deadline
      : Date.now() - connectFailSince >= CONNECT_RETRY_LIMIT_MS;
  };
  for (;;) {
    let client: SignalClient;
    try {
      client = await SignalClient.connect(getWsUrl());
    } catch (err) {
      // Dial failure, including a server that is draining (HTTP 503).
      if (connectFailureExpired()) throw err;
      onWaiting("network");
      await sleep(failureDelay);
      failureDelay = Math.min(failureDelay * 2, 15_000);
      continue;
    }
    try {
      client.send("join", { version: PROTOCOL_VERSION, sessionId, clientType: "browser" });
      return { client, welcome: await waitForWithErrors(client, "welcome") };
    } catch (err) {
      client.close();
      let wait: number;
      let kind: JoinWait;
      if (err instanceof SignalError) {
        // The server answered, so any earlier outage is over: a later one
        // gets its own connection-failure allowance.
        connectFailSince = 0;
        // session_not_found is retryable only when the server says so (it
        // does shortly after a restart, while links are being restored).
        if (opts.rejoin && (err.code === "session_not_found" || err.code === "session_full")) {
          if (Date.now() >= rejoinDeadline) throw opts.cause ?? err;
          onWaiting("sender");
          await sleep(REJOIN_POLL_MS);
          continue;
        }
        const retryable = err.code === "sender_reconnecting" ||
          (err.code === "session_not_found" && !!err.retryAfterMs);
        if (!retryable) throw err;
        wait = Math.min(15_000, Math.max(1_000, err.retryAfterMs || 2_000));
        if (err.code === "session_not_found") {
          notFoundSince ||= Date.now();
          if (Date.now() - notFoundSince >= NOT_FOUND_RETRY_LIMIT_MS) throw err;
          kind = "lookup";
        } else {
          sawSenderReconnecting = true;
          if (Date.now() >= deadline) throw new Error("The sender did not reconnect in time.");
          kind = "sender";
        }
      } else if ((err as Error).message.startsWith("Connection closed")) {
        if (connectFailureExpired()) throw err;
        wait = failureDelay;
        failureDelay = Math.min(failureDelay * 2, 15_000);
        kind = "network";
      } else {
        throw err;
      }
      onWaiting(kind);
      await sleep(wait);
    }
  }
}

// Determine WebSocket URL from page location.
function getWsUrl(): string {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${location.host}/ws`;
}

// Establish a WebRTC connection with TURN relay fallback.
// 1. First attempt: STUN only (no TURN relay)
// 2. Relay retry: requests TURN credentials from server, coordinating a
//    two-sided consent handshake with the peer (see relay-consent.ts's
//    RelayConsentWatch — the same state machine as internal/conn/relay.go's
//    RetryWithRelay). Relay is never used without this side's own consent.
async function establishP2PWithRetry(
  sigClient: SignalClient,
  isSender: boolean,
  iceServers: ICEServerConfig[] | undefined,
  turnAvailable: boolean,
  confirmRelay: () => Promise<boolean>,
  onStage: (detail: string) => void,
): Promise<{ dc: RTCDataChannel; pc: RTCPeerConnection }> {
  const { stun } = splitIceServers(iceServers);
  const peerRole = isSender ? "receiver" : "sender";

  // Watch relay-retry/relay-denied/peer-left before attempt 1, so a signal
  // that arrives while attempt 1 is still running isn't missed.
  const watch = new RelayConsentWatch(sigClient);
  // peerFail() reports the watch's current abort condition using the same
  // user-facing text CLI/rsync/tunnel use (see relay-consent.ts's message
  // table) — neither this function's caller has a separate "OnError"
  // channel, so the thrown Error's message IS what the user sees.
  const peerFail = (): never => {
    const message = peerErrorMessage(watch, peerRole);
    if (watch.state === "declined") throw new PeerRelayDeclinedError(message, watch.denyReason);
    throw new Error(message);
  };
  try {
    // Attempt 1: STUN only.
    log(`P2P attempt 1: STUN only (${stun.length} servers, isSender=${isSender})`);
    try {
      return await establishWebRTC(sigClient, isSender, (_method, _state, detail) => { if (detail) onStage(detail); }, undefined, 15000, stun);
    } catch (err) {
      log(`P2P attempt 1 failed: ${(err as Error).message}`);
      if (watch.state === "left" || sigClient.closed || sigClient.peerLeft) {
        throw new Error("Peer disconnected");
      }
      // Fall through to relay retry if TURN available.
    }

    log(`P2P: direct connection failed, TURN available: ${turnAvailable}`);
    if (!turnAvailable) {
      throw new Error("Could not establish P2P connection (no TURN relay available)");
    }

    // Step 2: if the peer has already declined (or left, or signaling was
    // lost) while attempt 1 was running, fail now — don't send relay-retry,
    // don't prompt, don't fetch credentials.
    if (isAborted(watch)) {
      peerFail();
    }

    // Step 3: signal our pending consent and wait for TURN credentials,
    // aborting if the peer declines/leaves or signaling is lost.
    log("P2P: requesting TURN relay credentials");
    onStage("Direct connection failed; requesting relay access");
    const turnCredsPromise = sigClient.waitFor("turn-credentials", 30000);
    turnCredsPromise.catch(() => {});
    sigClient.discardHeld();
    sigClient.send("relay-retry", { consent: RELAY_CONSENT_PENDING });

    let turnCredsEnv;
    try {
      turnCredsEnv = await raceExit(watch, turnCredsPromise);
    } catch (err) {
      if (watch.exit.aborted) peerFail();
      throw err;
    }
    const turnServers: RTCIceServer[] = (turnCredsEnv.payload?.iceServers || []).map(
      (s: ICEServerConfig) => ({
        urls: s.urls,
        username: s.username,
        credential: s.credential,
      })
    );
    if (turnServers.length === 0) {
      throw new Error("Server returned empty TURN credentials");
    }
    log(`P2P: received ${turnServers.length} TURN servers`);

    // Step 4: ask the user for consent while the peer is being notified in
    // parallel. confirm() blocks the page, so yield once after it returns —
    // a message queued during the dialog (e.g. the peer's decline) needs a
    // turn of the event loop to reach our handlers before we check state.
    const allowed = await confirmRelay();
    await new Promise((r) => setTimeout(r, 0));
    if (!allowed) {
      sigClient.send("relay-denied", { reason: RELAY_DENIED_DECLINED });
      throw new RelayDeclinedLocallyError("P2P connection failed and relay was declined");
    }
    // Our own consent, but the peer may have declined while we were
    // prompting: check once more before committing to it.
    if (isAborted(watch)) {
      peerFail();
    }
    sigClient.send("relay-retry", { consent: RELAY_CONSENT_GRANTED });

    // Step 5: wait for the peer's decision (bounded because a human may be
    // answering on the other side).
    log("P2P: waiting for peer to agree to relay retry");
    onStage(relayWaitingMessage(peerRole));
    const decision = await watch.waitForDecision(120000);
    if (decision === "denied" || decision === "left" || decision === "closed") {
      peerFail();
    }
    if (decision === "timeout") {
      throw new RelayDecisionTimeoutError(relayTimeoutMessage(peerRole));
    }

    // Step 6: brief abortable pause, then retry over the relay. A failure
    // here that coincides with a decline/leave/loss reports that instead of
    // the raw attempt-2 error.
    try {
      await raceExit(watch, new Promise((r) => setTimeout(r, 500)));
    } catch {
      peerFail();
    }
    log("P2P attempt 2: TURN relay");
    try {
      return await establishWebRTC(sigClient, isSender, (_method, _state, detail) => { if (detail) onStage(`Relay attempt: ${detail}`); }, undefined, 15000, [...stun, ...turnServers], watch.exit);
    } catch (err) {
      if (isAborted(watch)) {
        peerFail();
      }
      throw err;
    }
  } finally {
    watch.dispose();
  }
}

// ─── PLATFORM DETECTION ──────────────────────────────────────

type OS = "darwin" | "windows" | "linux";
type Arch = "amd64" | "arm64";
interface Platform { os: OS; arch: Arch }

const OS_LABELS: Record<OS, string> = { darwin: "macOS", windows: "Windows", linux: "Linux" };

function detectPlatform(): Platform {
  const ua = navigator.userAgent;
  const uaData = (navigator as any).userAgentData;

  let os: OS = "linux";
  let arch: Arch = "amd64";

  // Detect OS.
  if (uaData?.platform) {
    const p = uaData.platform.toLowerCase();
    if (p === "macos" || p === "ios") os = "darwin";
    else if (p === "windows") os = "windows";
  } else {
    if (/Mac|iPhone|iPad/.test(ua)) os = "darwin";
    else if (/Windows/.test(ua)) os = "windows";
  }

  // Detect architecture. Refined asynchronously by refinePlatform() where
  // the browser exposes it (Chromium's high-entropy client hints).
  if (/aarch64|arm64/i.test(ua)) {
    arch = "arm64";
  } else if (os === "darwin") {
    // Most modern Macs are ARM64; UA is unreliable for detection.
    arch = "arm64";
  }

  return { os, arch };
}

async function refinePlatform(platform: Platform): Promise<Platform> {
  const uaData = (navigator as any).userAgentData;
  if (typeof uaData?.getHighEntropyValues !== "function") return platform;
  try {
    const { architecture } = await uaData.getHighEntropyValues(["architecture"]);
    if (architecture === "arm") return { ...platform, arch: "arm64" };
    if (architecture === "x86") return { ...platform, arch: "amd64" };
  } catch {
    // Hints unavailable; keep the user-agent guess.
  }
  return platform;
}

function archLabel(os: OS, arch: Arch): string {
  if (os === "darwin") return arch === "arm64" ? "Apple silicon (arm64)" : "Intel (amd64)";
  return arch === "arm64" ? "ARM (arm64)" : "x86-64 (amd64)";
}

// Linux picks its architecture with a toggle that drives both the download
// button and the package snippets. It follows detection until clicked.
let linuxArch: Arch = "amd64";
let linuxArchChosen = false;

// Point each platform's download button at the detected architecture for
// that OS (or its most common one), with the other architecture as a link.
function applyDownloadLinks(platform: Platform): void {
  if (!linuxArchChosen) linuxArch = platform.os === "linux" ? platform.arch : "amd64";
  for (const group of document.querySelectorAll<HTMLElement>("[data-download-os]")) {
    const os = group.dataset.downloadOs as OS;
    if (!(os in OS_LABELS)) continue;
    const primary: Arch = os === "linux"
      ? linuxArch
      : os === platform.os ? platform.arch : (os === "darwin" ? "arm64" : "amd64");
    const alternate: Arch = primary === "arm64" ? "amd64" : "arm64";
    const button = group.querySelector<HTMLAnchorElement>(".download-btn");
    const label = group.querySelector(".download-platform");
    const alt = group.querySelector<HTMLAnchorElement>(".download-alt");
    if (button) button.href = `/dl/${os}/${primary}`;
    if (label) label.textContent = archLabel(os, primary);
    if (alt) {
      alt.href = `/dl/${os}/${alternate}`;
      alt.textContent = `or ${archLabel(os, alternate)}`;
    }
  }

  // Linux package snippets point at this server's /dl redirects, using the
  // selected Linux architecture (release packages are sp2p_{amd64,arm64}.*).
  for (const el of document.querySelectorAll<HTMLElement>("code[data-template]")) {
    el.textContent = (el.dataset.template ?? "")
      .split("{origin}").join(location.origin)
      .split("{arch}").join(linuxArch);
  }
  for (const opt of document.querySelectorAll<HTMLButtonElement>(".arch-opt")) {
    opt.setAttribute("aria-pressed", String(opt.dataset.arch === linuxArch));
  }
}

function initArchToggle(getPlatform: () => Platform): void {
  for (const opt of document.querySelectorAll<HTMLButtonElement>(".arch-opt")) {
    opt.addEventListener("click", () => {
      const arch = opt.dataset.arch;
      if (arch !== "amd64" && arch !== "arm64") return;
      linuxArch = arch;
      linuxArchChosen = true;
      applyDownloadLinks(getPlatform());
    });
  }
}

// ─── TABS ────────────────────────────────────────────────────

// Every [role="tablist"] gets ARIA tab behavior with roving focus. A tablist
// marked data-auto="platform" preselects the tab whose data-platforms list
// contains the visitor's OS; the others keep the tab marked selected in HTML.
function initTabs(platform: Platform): void {
  for (const list of document.querySelectorAll<HTMLElement>('[role="tablist"]')) {
    const tabs = Array.from(list.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
    if (tabs.length === 0) continue;

    const selectTab = (selectedTab: HTMLButtonElement, moveFocus: boolean, animate: boolean): void => {
      for (const tab of tabs) {
        const isSelected = tab === selectedTab;
        tab.setAttribute("aria-selected", String(isSelected));
        tab.tabIndex = isSelected ? 0 : -1;
        const panelId = tab.getAttribute("aria-controls");
        const panel = panelId ? document.getElementById(panelId) : null;
        if (!panel) continue;
        const wasHidden = panel.hidden;
        panel.hidden = !isSelected;
        if (isSelected && wasHidden && animate) {
          panel.classList.remove("panel-in");
          void panel.offsetWidth; // restart the entrance animation
          panel.classList.add("panel-in");
        }
      }
      if (moveFocus) selectedTab.focus();
    };

    let initial = tabs.find((tab) => tab.getAttribute("aria-selected") === "true") ?? tabs[0];
    if (list.dataset.auto === "platform") {
      const match = tabs.find((tab) => (tab.dataset.platforms ?? "").split(/\s+/).includes(platform.os));
      if (match) initial = match;
    }
    selectTab(initial, false, false);

    tabs.forEach((tab, index) => {
      tab.addEventListener("click", () => selectTab(tab, false, true));
      tab.addEventListener("keydown", (event) => {
        let nextIndex: number | null = null;
        if (event.key === "ArrowRight" || event.key === "ArrowDown") {
          nextIndex = (index + 1) % tabs.length;
        } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
          nextIndex = (index - 1 + tabs.length) % tabs.length;
        } else if (event.key === "Home") {
          nextIndex = 0;
        } else if (event.key === "End") {
          nextIndex = tabs.length - 1;
        }
        if (nextIndex === null) return;
        event.preventDefault();
        selectTab(tabs[nextIndex], true, true);
      });
    });
  }
}

// ─── COPY BOXES ──────────────────────────────────────────────

// Click (or Enter/Space) on any .copy-box copies its <code>, preferring a
// data-copy-text prefix over the displayed text (e.g. "<file>" placeholders).
function initCopyBoxes(): void {
  for (const box of document.querySelectorAll<HTMLElement>(".copy-box")) {
    const copy = async (): Promise<void> => {
      const code = box.querySelector("code") as HTMLElement | null;
      if (!code) return;
      const text = code.dataset.copyText || code.textContent;
      if (!text) return;
      await navigator.clipboard.writeText(text);
      const hint = box.querySelector(".copy-hint");
      if (hint) {
        hint.textContent = "copied!";
        box.classList.add("copied");
        setTimeout(() => {
          hint.textContent = "click to copy";
          box.classList.remove("copied");
        }, 2000);
      }
    };
    box.addEventListener("click", () => { void copy(); });
    if (!(box instanceof HTMLButtonElement)) {
      box.tabIndex = 0;
      box.setAttribute("role", "button");
      box.addEventListener("keydown", (event) => {
        if (event.key !== "Enter" && event.key !== " ") return;
        event.preventDefault();
        void copy();
      });
    }
  }
}

// ─── SCROLL REVEAL ───────────────────────────────────────────

function initReveal(): void {
  const elements = Array.from(document.querySelectorAll<HTMLElement>(".reveal"));
  if (!("IntersectionObserver" in window)) {
    elements.forEach((el) => el.classList.add("is-in"));
    return;
  }
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      entry.target.classList.add("is-in");
      observer.unobserve(entry.target);
    }
  }, { rootMargin: "0px 0px -8% 0px" });
  elements.forEach((el) => observer.observe(el));
}

function initZeroInstallSection(): void {
  const section = document.querySelector<HTMLElement>(".zero-install-section");
  if (!section) return;
  const origin = location.origin;
  const curlEl = section.querySelector<HTMLElement>(".send-curl");
  const wgetEl = section.querySelector<HTMLElement>(".send-wget");
  const psEl = section.querySelector<HTMLElement>(".send-powershell");
  if (curlEl) {
    curlEl.textContent = `curl -f ${origin} | sh -s <file>`;
    curlEl.dataset.copyText = `curl -f ${origin} | sh -s `;
  }
  if (wgetEl) {
    wgetEl.textContent = `wget -O- ${origin} | sh -s <file>`;
    wgetEl.dataset.copyText = `wget -O- ${origin} | sh -s `;
  }
  if (psEl) {
    psEl.textContent = `& ([scriptblock]::Create((irm ${origin}/ps))) '<file>'`;
    psEl.dataset.copyText = `& ([scriptblock]::Create((irm ${origin}/ps))) '`;
  }
}

function initUsageSection(): void {
  const origin = location.origin;

  const setCommand = (selector: string, value: string, copyText = value): void => {
    const element = document.querySelector<HTMLElement>(selector);
    if (!element) return;
    element.textContent = value;
    element.dataset.copyText = copyText;
  };

  setCommand(".agent-skill-command", `npx skills add ${origin}`);
  setCommand(".agent-send-prompt", `Please send [file] using ${origin}/llm`);
  setCommand(".agent-rsync-prompt", `Please sync [source directory] to [destination directory] with rsync using ${origin}/llm`);
  setCommand(".agent-tunnel-prompt", `Please forward [TCP or Unix target endpoint] to [TCP or Unix local listener endpoint] using ${origin}/llm`);

  setCommand(".rsync-send-command", `sp2p rsync send --server ${origin} -- -av --partial ./photos/ sp2p::share/`);
  setCommand(".rsync-recv-command", `sp2p rsync recv --server ${origin} CODE ./backup`);
  setCommand(".rsync-serve-command", `sp2p rsync send --server ${origin} ./photos`);
  setCommand(".rsync-download-command", `sp2p rsync recv --server ${origin} CODE -- -av --partial sp2p::share/ ./photos/`);
  setCommand(".tunnel-serve-tcp-command", `sp2p tunnel serve --server ${origin} --to tcp://127.0.0.1:5432`);
  setCommand(".tunnel-connect-tcp-command", `sp2p tunnel connect --server ${origin} --listen tcp://127.0.0.1:15432 CODE`);
  setCommand(".tunnel-serve-unix-command", `sp2p tunnel serve --server ${origin} --to unix:///run/example/service.sock`);
  setCommand(".tunnel-connect-unix-command", `sp2p tunnel connect --server ${origin} --listen unix:///tmp/sp2p-example.sock CODE`);
  setCommand(".tunnel-serve-stdio-command", `sp2p tunnel serve --server ${origin} --stdio`);
  setCommand(".tunnel-connect-stdio-command", `sp2p tunnel connect --server ${origin} --stdio CODE`);
  setCommand(".cli-send-command", `sp2p send -server ${origin} <file>`, `sp2p send -server ${origin} `);
  setCommand(".cli-recv-command", `sp2p receive -server ${origin} CODE`);

}

// ─── SEND PAGE ───────────────────────────────────────────────

// Only show a negotiated protocol after successful transcript confirmation.
function showProtocol(protocol: 2 | 3): void {
  log(`authenticated transfer protocol v${protocol}`);
  if (protocol === 2) show($(".legacy-warning"));
}

async function initSend(): Promise<void> {
  initZeroInstallSection();
  initUsageSection();

  const dropZone = $(".drop-zone");
  const zeroInstallSection = $(".zero-install-section");
  const usageSection = $(".usage-section");
  const installSection = document.querySelector<HTMLElement>(".install-section");
  const fileInput = $(".file-input") as HTMLInputElement;
  const legacyCrypto = $(".legacy-crypto") as HTMLInputElement;
  const shareDisplay = $(".share-display");
  const shareUrl = $(".share-url");
  const shareCurl = $(".share-curl");
  const shareWget = $(".share-wget");
  const sharePowershell = $(".share-powershell");
  const shareCli = $(".share-cli");
  const shareAgent = $(".share-agent");

  const stepsContainer = $(".steps");
  const progressContainer = $(".progress-container");
  const progressBar = $(".progress-bar-fill");
  const progressInfo = $(".progress-info");
  const statusText = $(".status-text");
  const completeContainer = $(".complete");

  // File selection.
  let selectedFiles: File[] = [];

  setupDragDrop(dropZone, (files) => {
    selectedFiles = files;
    startSend(selectedFiles);
  });

  fileInput.addEventListener("change", () => {
    if (fileInput.files?.length) {
      selectedFiles = Array.from(fileInput.files);
      startSend(selectedFiles);
    }
  });

  dropZone.addEventListener("click", () => fileInput.click());
  dropZone.addEventListener("keydown", (event) => {
    if (event.target !== dropZone || (event.key !== "Enter" && event.key !== " ")) return;
    event.preventDefault();
    fileInput.click();
  });

  async function startSend(files: File[]): Promise<void> {
    const isSingleFile = files.length === 1;
    const file = files[0]; // used for single-file path
    const transferName = isSingleFile ? file.name : MULTI_FILE_ARCHIVE_NAME;
    let transferSize = file.size;
    let preparedArchive: TarArchive | undefined;
    hide(dropZone);
    hide($(".crypto-compatibility"));
    hide(zeroInstallSection);
    hide(usageSection);
    if (installSection) hide(installSection);
    show(stepsContainer);

    let sigClient: SignalClient | null = null;
    let pc = null as RTCPeerConnection | null;
    let sender: ResumableSender | null = null;
    // Set once the link has ended for good, by a completed handshake's done.
    let linkDone = false;
    // Tab close before pairing ends the link instead of leaving it open.
    // A bfcache-bound page keeps its state; on restore the dead socket resumes.
    const onPageHide = (event: PageTransitionEvent) => { if (!event.persisted) sender?.closeLink("cancel"); };

    try {
      if (!isSingleFile) {
        // Validate paths and retain the exact TAR size before publishing a code.
        preparedArchive = createTar(files);
        transferSize = preparedArchive.totalSize;
      }
      // Step 1: Generate seed.
      log("generating encryption seed");
      const { encoded: seedEncoded, raw: seedRaw } = generateTransferSeed(legacyCrypto.checked);

      // Steps 2-3: Connect to the signaling server and register the session.
      setStepStatus($(".step-connect"), "active");
      const opened = await ResumableSender.open(getWsUrl(), { version: PROTOCOL_VERSION, clientType: "browser" });
      sender = opened.sender;
      const welcome = opened.welcome;
      sigClient = sender.client;
      window.addEventListener("pagehide", onPageHide);
      setStepStatus($(".step-connect"), "done");
      const sessionId = welcome.payload.sessionId;
      const serverIceServers: ICEServerConfig[] | undefined =
        welcome.payload.iceServers;
      const serverTurnAvailable: boolean = !!welcome.payload.turnAvailable;
      log(`session ${sessionId}: ${serverIceServers?.length ?? 0} ICE servers, TURN available: ${serverTurnAvailable}`);

      // Encrypt and send file-info for receiver preview (best-effort).
      try {
        const fileInfoMeta = {
          name: transferName,
          size: transferSize,
          isFolder: !isSingleFile,
          fileCount: isSingleFile ? 0 : files.length,
        };
        const metaJSON = new TextEncoder().encode(JSON.stringify(fileInfoMeta));
        const encBlob = await encryptFileInfo(seedRaw, metaJSON);
        const b64 = bytesToBase64(encBlob);
        sender.setFileInfo({ data: b64 });
      } catch {}

      // Show share links.
      const code = `${sessionId}-${seedEncoded}`;
      const origin = location.origin;
      shareUrl.textContent = `${origin}/r#${code}`;
      shareCurl.textContent = `curl -f ${origin}/r | sh -s ${code}`;
      shareWget.textContent = `wget -O- ${origin}/r | sh -s ${code}`;
      sharePowershell.textContent = `& ([scriptblock]::Create((irm ${origin}/ps/r))) '${code}'`;
      shareCli.textContent = `sp2p receive -server ${origin} ${code}`;
      shareAgent.textContent = `AI Agent: Please receive file session ${code} using ${origin}/llm`;
      show(shareDisplay);
      if (sender.linkExpiresAt > 0) {
        const expiry = document.createElement("p");
        expiry.className = "share-expiry";
        expiry.textContent = `Link works until ${formatLinkExpiry(sender.linkExpiresAt)}`;
        shareDisplay.appendChild(expiry);
      }

      // Wire up QR button.
      const shareUrlText = `${origin}/r#${code}`;
      const qrBtn = shareDisplay.querySelector(".qr-btn");
      if (qrBtn) {
        qrBtn.addEventListener("click", () => showQRModal(shareUrlText));
      }

      // Steps 4-7: wait for a receiver, exchange keys, establish P2P, and
      // confirm the channel. A pairing that fails before confirmation re-arms
      // a resumable link (same ID and seed) so one bad joiner cannot burn it.
      const verifyEl = $(".verify-code");
      const p2pLabel = $(".step-p2p").textContent ?? "";
      const serverWaiting = "Waiting for receiver... Keep this tab open.";
      let rearms = 0;
      let rearmText = "";
      const onWaitState = (state: ReconnectState) => {
        statusText.textContent = state === "reconnecting"
          ? "Reconnecting to the server… the link still works."
          : rearms > 0 ? rearmText : serverWaiting;
      };
      const pairOnce = async (peer: { client: SignalClient; envelope: Envelope }) => {
        const sigClient = peer.client;
        // Key exchange.
        // Pre-subscribe to "crypto" BEFORE generating keys so we don't miss
        // the receiver's message if it arrives during key generation.
        setStepStatus($(".step-crypto"), "active");
        const cryptoPromise = waitForWithErrors(sigClient, "crypto");
        cryptoPromise.catch(() => {});
        log("generating X25519 key pair");
        const kp = await generateKeyPair();
        const myPub = await exportTransferPublicKey(kp.publicKey);
        const cryptoMsg = await cryptoPromise;
        const peerPub = base64ToBytes(cryptoMsg.payload.publicKey);
        const protocol = transferProtocol(myPub, peerPub);
        const { keys, kemCiphertext } = await deriveSenderKeys(
          kp.privateKey, seedRaw, sessionId, myPub, peerPub, cryptoMsg.payload.mlkem768,
        );
        if (sigClient.peerLeft) throw new Error("Peer disconnected");
        if (sigClient.closed) throw new Error("Signaling server disconnected");
        sigClient.send("crypto", { publicKey: bytesToBase64(myPub), mlkem768: kemCiphertext, parallelWebRTC: true });
        setStepStatus($(".step-crypto"), "done");

        // Show verification code so both sides can confirm the connection.
        verifyEl.innerHTML = `Verify: <code>${keys.verifyCode}</code>`;
        show(verifyEl);

        // Establish WebRTC (with automatic retry on failure).
        statusText.textContent = "";
        setStepStatus($(".step-p2p"), "active");
        const { dc, pc: peerConn } = await establishP2PWithRetry(
          sigClient,
          true,
          serverIceServers,
          serverTurnAvailable,
          () => Promise.resolve(confirm(
            "Direct P2P connection failed. Allow relaying encrypted data through the server?\n\n" +
            "Your data remains end-to-end encrypted, but the relay server will see connection metadata."
          )),
          detail => { $(".step-p2p").textContent = `Establishing P2P connection — ${detail}`; },
        );
        pc = peerConn;
        $(".step-p2p").textContent = "Establishing P2P connection — Authenticating peer";

        // All v3 peers authenticate the candidate before key confirmation.
        log("authenticating and confirming data channel");
        const extraBuffered = await confirmDataChannel(dc, keys, myPub, peerPub, true, protocol);
        return { sigClient, cryptoMsg, protocol, keys, myPub, peerPub, dc, pc: peerConn, extraBuffered };
      };
      const mayRearm = (err: unknown): boolean =>
        sender!.canRearm && rearms < MAX_REARMS &&
        !(err instanceof RelayDeclinedLocallyError) &&
        !(err instanceof SignalError && (err.code === "link_expired" || err.code === "link_closed"));

      let pairing: Awaited<ReturnType<typeof pairOnce>>;
      for (;;) {
        setStepStatus($(".step-wait"), "active");
        statusText.textContent = rearms > 0 ? rearmText : serverWaiting;
        // A resumable link survives socket drops until it expires; against a
        // server without resume, a dropped socket ends the wait as before.
        const peer = await sender.waitForPeer(onWaitState);
        sigClient = peer.client;
        window.removeEventListener("pagehide", onPageHide);
        // Joining claims the session; no one else can join until it re-arms.
        hide(shareDisplay);
        statusText.textContent = "Exchanging encryption keys...";
        closeQRModal();
        setStepStatus($(".step-wait"), "done");
        try {
          pairing = await pairOnce(peer);
          break;
        } catch (err) {
          if (!mayRearm(err)) throw err;
          rearms++;
          rearmText = rearmStatus(err);
          log(`pairing failed (${(err as Error).message}); re-arming link (${rearms}/${MAX_REARMS})`);
          pc?.close();
          pc = null;
          setStepStatus($(".step-wait"), "active");
          setStepStatus($(".step-crypto"), "pending");
          setStepStatus($(".step-p2p"), "pending");
          $(".step-p2p").textContent = p2pLabel;
          hide(verifyEl);
          verifyEl.innerHTML = "";
          statusText.textContent = rearmText;
          await sender.rearm(onWaitState);
          sigClient = sender.client;
          show(shareDisplay);
          statusText.textContent = rearmText;
          // Unpaired again: closing the tab cancels the link.
          window.addEventListener("pagehide", onPageHide);
        }
      }
      sigClient = pairing.sigClient;
      const { cryptoMsg, protocol, keys, myPub, peerPub, dc, pc: peerPc, extraBuffered } = pairing;
      pc = peerPc;
      log("key confirmation successful");
      log(usesHybrid(seedRaw) ? "authenticated hybrid key exchange: X25519 + ML-KEM-768" : "authenticated legacy key exchange: X25519");
      showProtocol(protocol);
      log("establishing encrypted stream");
      const enc = new EncryptedChannel(
        keys.senderToReceiver,
        keys.receiverToSender
      );
      const frameIO = protocol === 3 && cryptoMsg.payload.parallelWebRTC === true
        ? await negotiateParallelWebRTC(dc, peerPc, enc, extraBuffered, keys, myPub, peerPub, true,
          transferSize >= PARALLEL_MIN_BYTES ? PARALLEL_MAX_LANES : 1,
          detail => { $(".step-p2p").textContent = `Establishing P2P connection — ${detail}`; })
        : undefined;
      const transport = new DataChannelTransport(
        dc,
        enc,
        extraBuffered,
        peerPc.sctp?.maxMessageSize,
        protocol,
        frameIO,
      );
      $(".step-p2p").textContent = "P2P connected via WebRTC";
      setStepStatus($(".step-p2p"), "done");
      setStepStatus($(".step-transfer"), "active");
      show(progressContainer);
      statusText.textContent = "Sending file...";

      // Close signaling — no longer needed after P2P + key confirmation.
      log("closing signaling connection (P2P established)");
      sender.closeLink("done");
      linkDone = true;
      sigClient.close();

      // Start heartbeat for peer liveness detection over P2P.
      transport.startHeartbeat(() => pc?.close());
      const connectionCount = frameIO?.diagnostics().connections ?? 1;
      const connectionDetail = connectionCount > 1 ? `, ${connectionCount} connections` : "";
      const stopDiagnostics = monitorTransfer(peerPc, transport, relay => {
        $(".step-p2p").textContent = relay ? `Connected via WebRTC (TURN relay${connectionDetail})` : `P2P connected via WebRTC (direct${connectionDetail})`;
      }, frameIO?.peerConnections() ?? [peerPc]);

      // Best-effort cancel on tab close.
      const onBeforeUnload = () => { transport.sendCancel(); };
      window.addEventListener("beforeunload", onBeforeUnload);

      const startTime = Date.now();
      let sentBytes: number;

      log(`starting transfer: ${transferName} (${formatBytes(transferSize)})`);
      try {
        if (isSingleFile) {
          await sendFile(transport, file, (bytesSent) => {
            updateProgress(progressBar, progressInfo, bytesSent, file.size, startTime);
            if (bytesSent === file.size) statusText.textContent = "Waiting for receiver to verify...";
          });
          sentBytes = file.size;
        } else {
          sentBytes = await sendFiles(
            transport,
            files,
            MULTI_FILE_ARCHIVE_NAME,
            (bytesSent) => {
              updateProgress(progressBar, progressInfo, bytesSent, transferSize, startTime);
              if (bytesSent === transferSize) statusText.textContent = "Waiting for receiver to verify...";
            },
            preparedArchive
          );
        }
      } finally {
        stopDiagnostics();
        transport.stopHeartbeat();
        transport.close();
        window.removeEventListener("beforeunload", onBeforeUnload);
      }

      setStepStatus($(".step-transfer"), "done");
      hide(progressContainer);
      log(`transfer complete: ${formatBytes(sentBytes)} sent`);

      // Done.
      hide(stepsContainer);
      closeQRModal();
      hide(shareDisplay);
      statusText.textContent = "";
      const elapsed = (Date.now() - startTime) / 1000;
      const speed = sentBytes / elapsed;
      const desc = isSingleFile ? file.name : `${files.length} files`;
      showComplete(completeContainer, "Sent", desc, sentBytes, elapsed, speed);
      show(completeContainer);
    } catch (err) {
      statusText.textContent = "";
      showError(stepsContainer, (err as Error).message);
    } finally {
      window.removeEventListener("pagehide", onPageHide);
      if (!linkDone) sender?.closeLink("cancel");
      pc?.close();
      sender?.dispose();
      sigClient?.close();
    }
  }
}

// ─── RECEIVE PAGE ────────────────────────────────────────────

// Fetch encrypted file-info from the server, retrying once on 404.
// The sender sets file-info immediately, so it's usually available on the
// first attempt. A single retry handles the rare race where the receiver
// opens the link before the sender's file-info message is processed.
async function fetchFileInfo(
  sessionId: string,
  seedRaw: Uint8Array
): Promise<{ name: string; size: number; isFolder: boolean; fileCount: number } | null> {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const resp = await fetch(`/api/file-info/${sessionId}`);
      if (resp.ok) {
        const json = await resp.json();
        const encrypted = base64ToBytes(json.data);
        const plaintext = await decryptFileInfo(seedRaw, encrypted);
        return JSON.parse(new TextDecoder().decode(plaintext));
      }
      if (resp.status === 404 && attempt < 1) {
        await new Promise((r) => setTimeout(r, 500));
        continue;
      }
    } catch {
      if (attempt < 1) {
        await new Promise((r) => setTimeout(r, 500));
        continue;
      }
    }
    break;
  }
  return null;
}

// Shows the secondary "Open in app" link and store badges. The link is built
// from the in-memory code (the URL fragment has already been cleared).
function setupAppOpen(card: Element, code: string, tooLarge: boolean): void {
  const platform: AppPlatform | null = detectAppPlatform(navigator.userAgent, navigator.maxTouchPoints || 0);
  if (!platform) return;
  // Unreplaced "{{...}}" placeholders (a raw static file) count as unset, and
  // values are validated before they reach any URL.
  const data = (v: string | undefined, ok: RegExp): string => {
    const t = (v ?? "").trim();
    return t && !t.startsWith("{{") && ok.test(t) ? t : "";
  };
  const cfg = {
    appleAppStoreId: data(document.body.dataset.appleAppStoreId, /^[0-9]{1,20}$/),
    androidPackage: data(document.body.dataset.androidPackage, /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/),
  };
  const desktopAsset = data(
    /Macintosh/.test(navigator.userAgent) ? document.body.dataset.desktopAssetDarwin : document.body.dataset.desktopAssetWindows,
    /^sp2p-desktop_[A-Za-z0-9_.-]+$/,
  );
  const wrap = card.querySelector<HTMLElement>(".app-open")!;
  const open = wrap.querySelector<HTMLAnchorElement>(".app-open-link")!;
  open.href = buildAppLink(platform, location.host, code, cfg);

  const badge = (cls: string, href: string) => {
    const a = wrap.querySelector<HTMLAnchorElement>(cls)!;
    a.href = href;
    a.classList.remove("hidden");
  };
  let haveStoreLink = true;
  if (platform === "ios" && cfg.appleAppStoreId) badge(".store-badge-apple", appStoreURL(cfg.appleAppStoreId));
  else if (platform === "android" && cfg.androidPackage) badge(".store-badge-play", playStoreURL(cfg.androidPackage));
  else if (platform === "desktop" && desktopAsset) badge(".store-badge-desktop", `/dl/${desktopAsset}`);
  else haveStoreLink = false;
  // No public app for this platform (no store listing, no published desktop
  // release): say nothing about apps at all.
  if (!haveStoreLink) return;

  if (tooLarge) {
    wrap.querySelector(".app-get")!.classList.remove("hidden");
    wrap.classList.add("app-open-promoted");
  }
  show(wrap);
}

async function initReceive(): Promise<void> {
  const confirmContainer = $(".confirm-transfer");
  const stepsContainer = $(".steps");
  const progressContainer = $(".progress-container");
  const progressBar = $(".progress-bar-fill");
  const progressInfo = $(".progress-info");
  const completeContainer = $(".complete");
  const statusText = $(".status-text");

  // Read code from URL fragment.
  const hash = location.hash.substring(1);
  if (!hash) {
    show(stepsContainer);
    showError(stepsContainer, "No transfer code found in URL");
    return;
  }

  // Clear the hash from URL immediately for security.
  history.replaceState(null, "", location.pathname);

  let sigClient = null as SignalClient | null;
  let pc = null as RTCPeerConnection | null;

  try {
    const { sessionId, seed: seedEncoded } = parseCode(hash);
    log(`parsed transfer code: session ${sessionId}`);
    const seedRaw = decodeTransferSeed(seedEncoded);
    const code = `${sessionId}-${seedEncoded}`;

    // Show steps immediately so the user sees progress right away.
    show(stepsContainer);
    setStepStatus($(".step-connect"), "active");

    // Fetch preview before opening a socket: user decisions have no deadline.
    const fileInfoPromise = fetchFileInfo(sessionId, seedRaw);

    // Wait for file-info (runs in parallel with WS connect, so usually instant).
    // If available, show confirmation card BEFORE joining so the sender doesn't
    // start its crypto timer while the user is deciding.
    const fileInfo = await fileInfoPromise;
    if (fileInfo) {
      // Populate confirmation card.
      const nameEl = confirmContainer.querySelector(".confirm-file")!;
      const sizeEl = confirmContainer.querySelector(".confirm-size")!;
      nameEl.textContent = fileInfo.name;
      sizeEl.textContent = fileInfo.size ? formatBytes(fileInfo.size) : "Unknown size";
      if (fileInfo.fileCount > 0) {
        sizeEl.textContent += ` (${fileInfo.fileCount} files)`;
      }
    }

    // Populate CLI commands.
    const origin = location.origin;
    const curlEl = confirmContainer.querySelector(".confirm-curl")!;
    const wgetEl = confirmContainer.querySelector(".confirm-wget")!;
    const psEl = confirmContainer.querySelector(".confirm-powershell")!;
    const cliEl = confirmContainer.querySelector(".confirm-cli")!;
    curlEl.textContent = `curl -f ${origin}/r | sh -s ${code}`;
    wgetEl.textContent = `wget -O- ${origin}/r | sh -s ${code}`;
    psEl.textContent = `& ([scriptblock]::Create((irm ${origin}/ps/r))) '${code}'`;
    cliEl.textContent = `sp2p receive -server ${origin} ${code}`;

    const canStreamToDisk = "showSaveFilePicker" in window;
    const tooLargeForBrowser = !!fileInfo && fileInfo.size > 256 * 1024 * 1024 && !canStreamToDisk;
    setupAppOpen(confirmContainer, code, tooLargeForBrowser);

    // Invoke the picker in the click handler itself, before transient activation
    // expires during ICE/key exchange. Even a missing preview needs a gesture.
    let saveHandle: any = null;
    if (!fileInfo) {
      confirmContainer.querySelector(".confirm-file")!.textContent = "Incoming transfer";
      confirmContainer.querySelector(".confirm-size")!.textContent = "Size unknown";
    }
    hide(stepsContainer);
    show(confirmContainer);
    const downloadButton = confirmContainer.querySelector<HTMLButtonElement>(".confirm-btn")!;
    downloadButton.textContent = canStreamToDisk
      ? "Choose file and save to disk"
      : "Download in browser (up to 256 MiB)";
    await new Promise<void>((resolve, reject) => {
      const choose = async () => {
        if (downloadButton.disabled) return;
        downloadButton.disabled = true;
        try {
          if (canStreamToDisk) {
            saveHandle = await (window as any).showSaveFilePicker({ suggestedName: fileInfo?.name || "received-file" });
          } else if (fileInfo && fileInfo.size > 256 * 1024 * 1024) {
            throw new Error("File exceeds the 256 MiB memory limit; choose disk streaming or use the CLI");
          }
          resolve();
        } catch (err) { reject(err); }
      };
      downloadButton.addEventListener("click", () => { void choose(); }, { once: true });
    });
    confirmContainer.remove();
    show(stepsContainer);

    // Join, exchange keys, establish P2P, and confirm the channel. When the
    // sender's link can be re-armed (peerResumable), a pairing that drops
    // before confirmation is retried: the sender re-arms the same link.
    const verifyEl = $(".verify-code");
    const p2pLabel = $(".step-p2p").textContent ?? "";
    let retries = 0;
    // Only a browser sender re-arms its link; a CLI sender does not.
    let peerRearms = false;
    let stage: "keys" | "p2p" | "confirm" = "keys";
    // Confirm-stage failures are never retried: a wrong code can surface as
    // a closed channel, indistinguishable from a dropped peer.
    const retryable = (err: Error): boolean => {
      if (!peerRearms || retries >= MAX_RECEIVER_RETRIES || stage === "confirm") return false;
      if (err instanceof RelayDeclinedLocallyError || err instanceof PeerRelayDeclinedError ||
        err instanceof RelayDecisionTimeoutError) return false;
      if (err instanceof SignalError) return false;
      if (stage === "keys") {
        return /^(Peer disconnected|Signaling server disconnected|Connection closed|Timeout waiting for crypto)/.test(err.message);
      }
      return true;
    };
    const pairOnce = async (rejoin: boolean, cause?: Error) => {
      stage = "keys";
      peerRearms = false; // errors before this attempt's welcome never retry
      // Join session and wait for welcome (or error).
      const joined = await connectAndJoin(sessionId, kind => {
        statusText.textContent = rejoin && kind !== "network"
          ? RECEIVER_RETRY_STATUS
          : kind === "lookup"
            ? "Looking for the sender… waiting."
            : kind === "network"
              ? "Can't reach the server… retrying."
              : "The sender is reconnecting… waiting.";
      }, { rejoin, cause });
      sigClient = joined.client;
      peerRearms = !!joined.welcome.payload?.peerResumable && joined.welcome.payload?.peerClientType === "browser";
      statusText.textContent = "";
      setStepStatus($(".step-connect"), "done");
      setStepStatus($(".step-join"), "active");
      const welcomeEnv = joined.welcome;
      const receiverIceServers: ICEServerConfig[] | undefined = welcomeEnv.payload?.iceServers;
      const receiverTurnAvailable: boolean = !!welcomeEnv.payload?.turnAvailable;
      log(`joined session: ${receiverIceServers?.length ?? 0} ICE servers, TURN available: ${receiverTurnAvailable}`);
      setStepStatus($(".step-join"), "done");

      // Key exchange.
      // Pre-subscribe to "crypto" BEFORE generating keys so we don't miss
      // the sender's message if it arrives during key generation.
      setStepStatus($(".step-crypto"), "active");
      const cryptoPromise = waitForWithErrors(sigClient, "crypto");
      cryptoPromise.catch(() => {});
      log("generating X25519 key pair");
      const kp = await generateKeyPair();
      const myPub = await exportTransferPublicKey(kp.publicKey);
      const kemKeyPair = generateKEMKeyPair(seedRaw);
      sigClient.send("crypto", {
        publicKey: bytesToBase64(myPub),
        mlkem768: kemKeyPair && bytesToBase64(kemKeyPair.publicKey),
        parallelWebRTC: true,
      });

      const cryptoMsg = await cryptoPromise;
      const peerPub = base64ToBytes(cryptoMsg.payload.publicKey);
      const protocol = transferProtocol(peerPub, myPub);
      const keys = await deriveReceiverKeys(
        kp.privateKey, seedRaw, sessionId, peerPub, myPub, kemKeyPair, cryptoMsg.payload.mlkem768,
      );
      if (sigClient.peerLeft) throw new Error("Peer disconnected");
      if (sigClient.closed) throw new Error("Signaling server disconnected");
      setStepStatus($(".step-crypto"), "done");

      // Show verification code so both sides can confirm the connection.
      verifyEl.innerHTML = `Verify: <code>${keys.verifyCode}</code>`;
      show(verifyEl);

      // Establish WebRTC (with automatic retry on failure).
      stage = "p2p";
      setStepStatus($(".step-p2p"), "active");
      const { dc, pc: peerConn } = await establishP2PWithRetry(
        sigClient,
        false,
        receiverIceServers,
        receiverTurnAvailable,
        () => Promise.resolve(confirm(
          "Direct P2P connection failed. Allow relaying encrypted data through the server?\n\n" +
          "Your data remains end-to-end encrypted, but the relay server will see connection metadata."
        )),
        detail => { $(".step-p2p").textContent = `Establishing P2P connection — ${detail}`; },
      );
      pc = peerConn;
      $(".step-p2p").textContent = "Establishing P2P connection — Authenticating peer";

      // All v3 peers authenticate the candidate before key confirmation.
      stage = "confirm";
      log("authenticating and confirming data channel");
      const extraBuffered = await confirmDataChannel(dc, keys, peerPub, myPub, false, protocol);
      return { cryptoMsg, protocol, keys, myPub, peerPub, dc, pc: peerConn, extraBuffered };
    };
    let pairing: Awaited<ReturnType<typeof pairOnce>>;
    let lastError: Error | undefined;
    for (let rejoin = false; ; rejoin = true) {
      try {
        pairing = await pairOnce(rejoin, lastError);
        break;
      } catch (err) {
        if (!retryable(err as Error)) throw err;
        retries++;
        lastError = err as Error;
        log(`pairing failed (${(err as Error).message}); rejoining (${retries}/${MAX_RECEIVER_RETRIES})`);
        pc?.close();
        pc = null;
        sigClient?.close();
        sigClient = null;
        setStepStatus($(".step-connect"), "active");
        setStepStatus($(".step-join"), "pending");
        setStepStatus($(".step-crypto"), "pending");
        setStepStatus($(".step-p2p"), "pending");
        $(".step-p2p").textContent = p2pLabel;
        hide(verifyEl);
        verifyEl.innerHTML = "";
        statusText.textContent = RECEIVER_RETRY_STATUS;
      }
    }
    const { cryptoMsg, protocol, keys, myPub, peerPub, dc, pc: peerPc, extraBuffered } = pairing;
    pc = peerPc;
    const sigClientFinal = sigClient!;
    log("key confirmation successful");
    log(usesHybrid(seedRaw) ? "authenticated hybrid key exchange: X25519 + ML-KEM-768" : "authenticated legacy key exchange: X25519");
    showProtocol(protocol);
    log("establishing encrypted stream");
    const enc = new EncryptedChannel(
      keys.receiverToSender,
      keys.senderToReceiver
    );
    const frameIO = protocol === 3 && cryptoMsg.payload.parallelWebRTC === true
      ? await negotiateParallelWebRTC(dc, peerPc, enc, extraBuffered, keys, peerPub, myPub, false, PARALLEL_MAX_LANES,
        detail => { $(".step-p2p").textContent = `Establishing P2P connection — ${detail}`; })
      : undefined;
    const transport = new DataChannelTransport(
      dc,
      enc,
      extraBuffered,
      peerPc.sctp?.maxMessageSize,
      protocol,
      frameIO,
    );
    $(".step-p2p").textContent = "P2P connected via WebRTC";
    setStepStatus($(".step-p2p"), "done");
    setStepStatus($(".step-transfer"), "active");
    show(progressContainer);
    statusText.textContent = "Receiving file...";

    // Close signaling — no longer needed after P2P + key confirmation.
    log("closing signaling connection (P2P established)");
    sigClientFinal.close();

    // Start heartbeat for peer liveness detection over P2P.
    transport.startHeartbeat(() => pc?.close());
    const connectionCount = frameIO?.diagnostics().connections ?? 1;
    const connectionDetail = connectionCount > 1 ? `, ${connectionCount} connections` : "";
    const stopDiagnostics = monitorTransfer(peerPc, transport, relay => {
      $(".step-p2p").textContent = relay ? `Connected via WebRTC (TURN relay${connectionDetail})` : `P2P connected via WebRTC (direct${connectionDetail})`;
    }, frameIO?.peerConnections() ?? [peerPc]);

    // Best-effort cancel on tab close.
    const onBeforeUnload = () => { transport.sendCancel(); };
    window.addEventListener("beforeunload", onBeforeUnload);

    const startTime = Date.now();
    let totalSize = 0;
    let fileCount = 0;
    let result: { meta: any; blob: Blob | null; totalBytes: number };
    try {
      result = await receiveFile(
        transport,
        (bytesRecv, fileMeta) => {
          if (fileMeta) {
            totalSize = fileMeta.size;
            fileCount = fileMeta.fileCount || 0;
          }
          updateProgress(progressBar, progressInfo, bytesRecv, totalSize, startTime, fileCount);
        },
        async (fileMeta) => {
          if (!saveHandle) return null;
          const writable = await saveHandle.createWritable();
          return {
            write: (chunk: Uint8Array) => writable.write(chunk),
            close: () => writable.close(),
            abort: (reason?: unknown) => writable.abort(reason),
          };
        }
      );
    } finally {
      stopDiagnostics();
      transport.stopHeartbeat();
      transport.close();
      window.removeEventListener("beforeunload", onBeforeUnload);
    }

    const { meta, blob, totalBytes: receivedBytes } = result;

    setStepStatus($(".step-transfer"), "done");
    hide(progressContainer);
    log(`transfer complete: ${formatBytes(receivedBytes)} received (${meta.name})`);

    // Download (only needed for in-memory fallback).
    if (blob) {
      downloadBlob(blob, meta.name);
    }

    hide(stepsContainer);
    statusText.textContent = "";
    const elapsed = (Date.now() - startTime) / 1000;
    const speed = receivedBytes / elapsed;
    const displayName = fileCount > 0 ? `${meta.name} (${fileCount} files)` : meta.name;
    showComplete(completeContainer, "Received", displayName, receivedBytes, elapsed, speed);
    show(completeContainer);
  } catch (err) {
    statusText.textContent = "";
    show(stepsContainer);
    showError(stepsContainer, friendlyReceiveError((err as Error).message));
  } finally {
    pc?.close();
    sigClient?.close();
  }
}

// Map raw server/protocol error messages to user-friendly text.
function friendlyReceiveError(msg: string): string {
  if (msg.includes("protocol version") || msg.includes("unsupported protocol")) {
    return "Unsupported signaling protocol. Upgrade the peer or server; transfer-version selection is automatic.";
  }
  if (msg.includes("transfer session not found")) {
    return "Transfer session not found — the link may have expired or is invalid.";
  }
  if (msg.includes("someone has already connected")) {
    return "Someone has already connected to this transfer session.";
  }
  if (msg.includes("Peer disconnected")) {
    return "Sender disconnected — the transfer was cancelled.";
  }
  return msg;
}

// Render a polished completion card.
function showComplete(
  container: HTMLElement,
  action: string,
  name: string,
  bytes: number,
  elapsed: number,
  speed: number
): void {
  container.innerHTML = "";
  const card = document.createElement("div");
  card.className = "complete-card";
  card.innerHTML =
    `<div class="complete-check">&#10003;</div>` +
    `<div class="complete-title">${action}</div>` +
    `<div class="complete-name">${escapeHtml(name)}</div>` +
    `<div class="complete-stats">` +
      `<span>${formatBytes(bytes)}</span>` +
      `<span class="complete-stats-sep">&middot;</span>` +
      `<span>${elapsed.toFixed(1)}s</span>` +
      `<span class="complete-stats-sep">&middot;</span>` +
      `<span>${formatBytes(speed)}/s</span>` +
    `</div>`;
  container.appendChild(card);
}

function escapeHtml(s: string): string {
  const d = document.createElement("div");
  d.textContent = s;
  return d.innerHTML;
}

// Initialize the footer version link and tooltip.
function initFooterVersion(): void {
  document.querySelectorAll<HTMLElement>(".footer-version").forEach((el) => {
    const v = el.dataset.version;
    const bt = el.dataset.buildTime;
    if (!v) {
      el.remove();
      return;
    }
    if (bt) el.title = "Built " + bt;
    if (v !== "dev") {
      const tag = "v" + v.replace(/^v/, "");
      const a = document.createElement("a");
      a.href = "https://github.com/zyno-io/sp2p";
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = v;
      el.appendChild(a);
    } else {
      el.textContent = v;
    }
    const sep = document.createElement("span");
    sep.className = "footer-sep";
    sep.innerHTML = "&middot;";
    el.after(sep);
  });
}

// The Privacy and Terms links cover the public sp2p.io service only, so a
// self-hosted server serving this same page keeps them hidden.
function initFooterLegal(): void {
  if (location.hostname !== "sp2p.io") return;
  document.querySelectorAll<HTMLElement>(".footer-legal").forEach((el) => {
    el.hidden = false;
  });
}

// Initialize based on page.
// Enables scroll-reveal styling; without JS, everything stays visible.
document.documentElement.classList.add("js");

document.addEventListener("DOMContentLoaded", () => {
  let platform = detectPlatform();
  initFooterVersion();
  initFooterLegal();
  initTabs(platform);
  applyDownloadLinks(platform);
  initArchToggle(() => platform);
  void refinePlatform(platform).then((refined) => {
    platform = refined;
    applyDownloadLinks(refined);
  });
  initCopyBoxes();
  initReveal();
  if (document.body.dataset.page === "send") {
    initSend();
  } else if (document.body.dataset.page === "receive") {
    initReceive();
  }
});

// On the receive page, reload when the hash changes so that pasting a new
// transfer-code URL (which only differs in the fragment) re-triggers the flow.
window.addEventListener("hashchange", () => {
  if (document.body.dataset.page === "receive") {
    location.reload();
  }
});
