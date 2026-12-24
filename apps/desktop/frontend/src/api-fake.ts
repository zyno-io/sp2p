// SPDX-License-Identifier: MIT

import type { Api, AppInfo, LinkState, OpenResult, Snapshot, TransferState } from "./api";

// Fixed data for the screenshot build. No backend, no clock reads: every
// timestamp is relative to FIXED_NOW.
const FIXED_NOW = Date.UTC(2026, 11, 16, 12, 0, 0);
const CODE = "k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A";
const SHARE_URL = `https://sp2p.io/r#${CODE}`;
const MIB = 1024 * 1024;
const GIB = 1024 * MIB;

const info: AppInfo = {
  version: "0.9.0",
  coreVersion: "0.9.0",
  server: "sp2p.io",
  platform: "darwin",
  downloadsDir: "/Users/alex/Downloads",
};

function link(over: Partial<LinkState>): LinkState {
  return {
    id: "link-1",
    rev: 2,
    seq: 1,
    source: "input",
    sessionId: "k7m2p9xq",
    host: "sp2p.io",
    defaultServer: true,
    postQuantum: true,
    status: "ready",
    previewRev: 3,
    name: "",
    size: 0,
    isFolder: false,
    fileCount: 0,
    destDir: "/Users/alex/Downloads",
    errorCode: "",
    errorMessage: "",
    errorDetail: "",
    transferId: "",
    ...over,
  };
}

function transfer(over: Partial<TransferState>): TransferState {
  return {
    id: "transfer-1",
    rev: 5,
    seq: 2,
    kind: "send",
    status: "waiting",
    phase: "",
    step: "server",
    tcpState: "",
    webrtcState: "",
    speedBps: 0,
    signaling: "",
    shareUrl: "",
    expiresMs: 0,
    verifyCode: "",
    method: "",
    relayed: false,
    peerType: "",
    name: "",
    size: 0,
    isFolder: false,
    fileCount: 0,
    done: 0,
    total: 0,
    approval: null,
    relay: false,
    rearm: null,
    savedPath: "",
    errorCode: "",
    errorMessage: "",
    errorDetail: "",
    startedMs: FIXED_NOW - 60_000,
    finishedMs: 0,
    durationMs: 0,
    ...over,
  };
}

const sendBase = {
  kind: "send",
  name: "design-assets",
  size: 412 * MIB,
  isFolder: true,
  fileCount: 24,
  shareUrl: SHARE_URL,
  // Real clock, not FIXED_NOW: formatExpiry measures against Date.now().
  expiresMs: Date.now() + 24 * 60 * 60_000 - 60_000,
};

const recvBase = {
  kind: "receive",
  name: "design-assets",
  size: 1536 * MIB,
  isFolder: true,
  fileCount: 48,
};

type FakeUpdate = Pick<Snapshot, "updateAvailable" | "updateReady" | "updateError">;
const noUpdate: FakeUpdate = { updateAvailable: "", updateReady: "", updateError: "" };

// The updater's status per state; every other state shows no update.
const updates: Record<string, FakeUpdate> = {
  "17-update-available": { ...noUpdate, updateAvailable: "1.4.0" },
  "18-update-ready": { ...noUpdate, updateAvailable: "1.4.0", updateReady: "1.4.0" },
  "19-update-ready-busy": { ...noUpdate, updateAvailable: "1.4.0", updateReady: "1.4.0" },
  "20-update-failed": {
    ...noUpdate,
    updateAvailable: "1.4.0",
    updateError: "The update could not be verified.",
  },
};

const states: Record<string, Omit<Snapshot, keyof FakeUpdate>> = {
  "01-idle": { rev: 1, links: [], transfers: [] },
  "17-update-available": { rev: 1, links: [], transfers: [] },
  "18-update-ready": { rev: 1, links: [], transfers: [] },
  "19-update-ready-busy": {
    rev: 5,
    links: [],
    transfers: [transfer({ ...sendBase, status: "waiting", shareUrl: SHARE_URL })],
  },
  "20-update-failed": { rev: 1, links: [], transfers: [] },
  "02-send-waiting": {
    rev: 5,
    links: [],
    transfers: [
      transfer({
        ...sendBase,
        status: "waiting",
        rearm: { reason: "peer_left", attempt: 1, max: 3 },
      }),
    ],
  },
  "03-send-connecting-verify": {
    rev: 6,
    links: [],
    transfers: [
      transfer({
        ...sendBase,
        status: "connecting",
        step: "route",
        tcpState: "failed",
        webrtcState: "trying",
        peerType: "browser",
        verifyCode: "a3f81c07",
      }),
    ],
  },
  "04-send-transferring": {
    rev: 7,
    links: [],
    transfers: [
      transfer({
        ...sendBase,
        status: "transferring",
        peerType: "browser",
        verifyCode: "a3f81c07",
        method: "webrtc",
        step: "data",
        speedBps: 11.4 * MIB,
        done: 187 * MIB,
        total: 412 * MIB,
      }),
    ],
  },
  "05-send-done": {
    rev: 8,
    links: [],
    transfers: [
      transfer({
        ...sendBase,
        status: "done",
        done: 412 * MIB,
        total: 412 * MIB,
        finishedMs: FIXED_NOW - 2_000,
        durationMs: 38_400,
        method: "webrtc",
      }),
    ],
  },
  "06-receive-loading": {
    rev: 2,
    links: [link({ status: "loading", previewRev: 0 })],
    transfers: [],
  },
  "07-receive-preview": {
    rev: 3,
    links: [
      link({ status: "ready", name: "invoice-2026-11.pdf", size: Math.round(2.4 * MIB), fileCount: 1 }),
    ],
    transfers: [],
  },
  "08-receive-preview-warnings": {
    rev: 3,
    links: [
      link({
        status: "ready",
        host: "files.example.net",
        defaultServer: false,
        postQuantum: false,
        name: "design-assets",
        size: 412 * MIB,
        isFolder: true,
        fileCount: 24,
      }),
    ],
    transfers: [],
  },
  "09-receive-unavailable": {
    rev: 3,
    links: [
      link({
        status: "unavailable",
        errorCode: "sender_offline",
        errorMessage: "The sender isn't connected. Ask them to open sp2p.",
        errorDetail: "preview: sender not found",
      }),
    ],
    transfers: [],
  },
  "10-approval-needed": {
    rev: 9,
    links: [],
    transfers: [
      transfer({
        ...recvBase,
        status: "approval",
        peerType: "app",
        verifyCode: "5be20d94",
        approval: { name: "backup.tar.gz", size: Math.round(3.1 * GIB), isFolder: false, fileCount: 1 },
      }),
    ],
  },
  "11-relay-prompt": {
    rev: 9,
    links: [],
    transfers: [transfer({ ...recvBase, status: "relay", relay: true })],
  },
  "12-receive-transferring": {
    rev: 10,
    links: [],
    transfers: [
      transfer({
        ...recvBase,
        status: "transferring",
        peerType: "app",
        verifyCode: "5be20d94",
        method: "tcp",
        step: "data",
        speedBps: 48.2 * MIB,
        done: 640 * MIB,
        total: 1536 * MIB,
      }),
    ],
  },
  "16-receive-transferring-relayed": {
    rev: 12,
    links: [],
    transfers: [
      transfer({
        ...recvBase,
        status: "transferring",
        peerType: "app",
        verifyCode: "5be20d94",
        method: "webrtc",
        relayed: true,
        step: "data",
        speedBps: 3.1 * MIB,
        done: 212 * MIB,
        total: 1536 * MIB,
      }),
    ],
  },
  "13-receive-done": {
    rev: 11,
    links: [],
    transfers: [
      transfer({
        ...recvBase,
        status: "done",
        done: 1536 * MIB,
        total: 1536 * MIB,
        savedPath: "/Users/alex/Downloads/design-assets",
        finishedMs: FIXED_NOW - 2_000,
        durationMs: 52_000,
        method: "tcp",
      }),
    ],
  },
  "21-receive-connecting": {
    rev: 5,
    links: [],
    transfers: [transfer({ ...recvBase, status: "connecting", step: "peer" })],
  },
  "22-send-verifying": {
    rev: 7,
    links: [],
    transfers: [
      transfer({
        ...sendBase,
        status: "transferring",
        step: "data",
        peerType: "cli",
        verifyCode: "a3f81c07",
        method: "tcp",
        done: 412 * MIB,
        total: 412 * MIB,
      }),
    ],
  },
  "23-error-connection": {
    rev: 7,
    links: [],
    transfers: [
      transfer({
        ...recvBase,
        status: "failed",
        step: "route",
        peerType: "browser",
        tcpState: "failed",
        webrtcState: "failed",
        errorCode: "p2p_failed",
        errorMessage: "Couldn't connect to the other device.",
        errorDetail: "all connection methods failed",
      }),
    ],
  },
  "14-error-wrong-code": {
    rev: 3,
    links: [
      link({
        status: "invalid",
        errorCode: "wrong_code",
        errorMessage: "The code doesn't match. Check the link.",
        errorDetail: "preview rejected by the sender",
      }),
    ],
    transfers: [],
  },
  "15-error-link-expired": {
    rev: 3,
    links: [
      link({
        status: "invalid",
        errorCode: "link_expired",
        errorMessage: "This link has expired or was closed.",
        errorDetail: "session not found",
      }),
    ],
    transfers: [],
  },
};

export const FAKE_STATES = Object.keys(states);

export function createFakeApi(params: URLSearchParams): Api {
  const state = params.get("state") ?? "01-idle";
  const platform = params.get("platform") === "windows" ? "windows" : "darwin";
  const noop = () => Promise.resolve();
  const none: OpenResult = { linkId: "", errorCode: "", errorMessage: "" };
  return {
    appInfo: () => Promise.resolve({ ...info, platform }),
    snapshot: () =>
      Promise.resolve({
        ...(updates[state] ?? noUpdate),
        ...(states[state] ?? states["01-idle"]),
      }),
    // Tests push events through this hook.
    onState: (cb) => {
      (window as unknown as { emitState: typeof cb }).emitState = cb;
      return () => {};
    },
    openLink: () => Promise.resolve(none),
    retryPreview: noop,
    acceptLink: () => Promise.resolve({ transferId: "", errorCode: "" }),
    declineLink: noop,
    cancel: noop,
    answerRelay: noop,
    approve: noop,
    dismiss: noop,
    pickFilesAndSend: noop,
    pickFolderAndSend: noop,
    pickDestination: noop,
    pasteLink: () => Promise.resolve(none),
    copyLink: noop,
    reveal: noop,
    openUpdate: noop,
    openPrivacy: noop,
    restartToUpdate: () => Promise.resolve("ok"),
  };
}
