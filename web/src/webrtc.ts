// SPDX-License-Identifier: MIT

// WebRTC connection establishment for the web UI.

import { log } from "./log";
import { SignalClient, Envelope } from "./signal";

// An inactive video transceiver sends and receives no media, but Chrome then
// requests 1 MiB receive / 256 KiB send UDP socket buffers for the bundled
// transport instead of 64 KiB. DataChannel-only connections otherwise drop
// bursts at the receiver's socket, which SCTP recovers from slowly at high RTT.
// max-bundle keeps a relay retry to one TURN allocation. Firefox is excluded:
// it holds extra allocations for the second section, and its max-bundle offers
// mark data bundle-only, which older pion peers cannot answer.
const BUFFER_HINT = typeof navigator === "undefined" || !/\bFirefox\//.test(navigator.userAgent);

export function addBufferHint(pc: RTCPeerConnection): void {
  if (!BUFFER_HINT) return;
  try { pc.addTransceiver("video", { direction: "inactive" }); } catch { /* optional */ }
}

const DEFAULT_STUN_SERVERS = [
  "stun:stun.l.google.com:19302",
  "stun:stun1.l.google.com:19302",
];

const DATA_CHANNEL_LABEL = "sp2p";
const MAX_EARLY_ICE_CANDIDATES = 128;

export interface WebRTCResult {
  dc: RTCDataChannel;
  pc: RTCPeerConnection;
}

export interface ICEServerConfig {
  urls: string[];
  username?: string;
  credential?: string;
}

// Split ICE servers into STUN-only and TURN servers.
export function splitIceServers(
  iceServers?: ICEServerConfig[]
): { stun: RTCIceServer[]; turn: RTCIceServer[] } {
  const stun: RTCIceServer[] = [];
  const turn: RTCIceServer[] = [];

  if (!iceServers || iceServers.length === 0) {
    return {
      stun: DEFAULT_STUN_SERVERS.map((url) => ({ urls: url })),
      turn: [],
    };
  }

  for (const s of iceServers) {
    const hasTurn = s.urls.some(
      (u) => u.startsWith("turn:") || u.startsWith("turns:")
    );
    if (hasTurn) {
      turn.push({ urls: s.urls, username: s.username, credential: s.credential });
    } else {
      stun.push({ urls: s.urls });
    }
  }

  if (stun.length === 0) {
    stun.push(...DEFAULT_STUN_SERVERS.map((url) => ({ urls: url as string | string[] })));
  }

  return { stun, turn };
}

// How long an attempt continues after the peer's signaling connection closes.
const PEER_LEFT_GRACE_MS = 1000;

// Establish a WebRTC connection using the signaling client.
// Only the provided rtcIceServers are used (caller controls STUN vs TURN inclusion).
// abort, if given, rejects the attempt the instant it fires (used for a relay
// retry's attempt 2, so a peer decline/leave/signaling-loss during it is
// reported immediately instead of waiting out timeoutMs) — see
// relay-consent.ts's RelayConsentWatch.exit. A leave still gets
// PEER_LEFT_GRACE_MS.
export function establishWebRTC(
  sigClient: SignalClient,
  isSender: boolean,
  onStatus?: (method: string, state: string, detail?: string) => void,
  iceServers?: ICEServerConfig[],
  timeoutMs = 15000,
  rtcIceServersOverride?: RTCIceServer[],
  abort?: AbortSignal
): Promise<WebRTCResult> {
  return new Promise((resolve, reject) => {
    if (sigClient.peerLeft) {
      reject(new Error("Peer disconnected"));
      return;
    }
    onStatus?.("WebRTC", "trying", "ICE gathering...");

    // Track exactly the handlers THIS attempt registers, so cleanup removes
    // only its own — never another attempt's, and never a longer-lived
    // listener another part of the app owns (e.g. relay-consent.ts's
    // RelayConsentWatch, which must keep seeing peer-left/relay-denied
    // across attempts).
    const ownHandlers: { type: string; fn: (env: Envelope) => void }[] = [];
    const on = (type: string, fn: (env: Envelope) => void) => {
      sigClient.on(type, fn);
      ownHandlers.push({ type, fn });
    };

    // A sender can't have a current answer or candidate before sending its
    // offer, so anything held is from an earlier attempt.
    if (isSender) sigClient.discardHeld(["answer", "candidate"]);

    const rtcIceServers: RTCIceServer[] =
      rtcIceServersOverride ??
      (iceServers && iceServers.length > 0
        ? iceServers.map((s) => ({
            urls: s.urls,
            username: s.username,
            credential: s.credential,
          }))
        : DEFAULT_STUN_SERVERS.map((url) => ({ urls: url })));

    log(`WebRTC: creating peer connection with ${rtcIceServers.length} ICE servers (isSender=${isSender})`);
    const pc = new RTCPeerConnection({
      iceServers: rtcIceServers,
      ...(BUFFER_HINT ? { bundlePolicy: "max-bundle" as const } : {}),
    });

    let settled = false;
    let timer: ReturnType<typeof setTimeout>;
    let finishGathering: (() => void) | undefined;

    function stage(detail: string) {
      if (settled) return;
      log(`WebRTC: ${detail}`);
      onStatus?.("WebRTC", "trying", detail);
    }

    function waitForGathering(): Promise<void> {
      if (pc.iceGatheringState === "complete") return Promise.resolve();
      stage("Gathering network addresses (ICE)");
      return new Promise(resolve => {
        const finish = () => {
          clearTimeout(gatherTimer);
          pc.removeEventListener("icegatheringstatechange", changed);
          finishGathering = undefined;
          resolve();
        };
        const changed = () => { if (pc.iceGatheringState === "complete") finish(); };
        const gatherTimer = setTimeout(finish, 3000);
        finishGathering = finish;
        pc.addEventListener("icegatheringstatechange", changed);
      });
    }

    function cleanup() {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(leftTimer);
      finishGathering?.();
      for (const { type, fn } of ownHandlers) {
        sigClient.removeHandler(type, fn);
      }
      abort?.removeEventListener("abort", onAbort);
    }

    function resolveClean(result: WebRTCResult) {
      cleanup();
      resolve(result);
    }

    function rejectClean(err: unknown) {
      if (settled) return;
      cleanup();
      pc.close();
      reject(err);
    }

    // Register error/peer-left handlers immediately so there's no gap
    // where these events could be missed.
    on("error", (env) => {
      rejectClean(new Error(env.payload?.message || "Signaling error"));
    });
    // This only means the peer's signaling connection closed. CLI releases
    // before v0.10.0 can close it by accident the moment their side of the data
    // channel opens, so give ours a moment to open too.
    let leftTimer: ReturnType<typeof setTimeout> | undefined;
    function onPeerLeft() {
      leftTimer ??= setTimeout(() => rejectClean(new Error("Peer disconnected")), PEER_LEFT_GRACE_MS);
    }
    on("peer-left", onPeerLeft);

    function onAbort() {
      if (sigClient.peerLeft) return onPeerLeft();
      rejectClean(new Error("Relay attempt aborted"));
    }
    if (abort) {
      if (abort.aborted) {
        rejectClean(new Error("Relay attempt aborted"));
        return;
      }
      abort.addEventListener("abort", onAbort);
    }

    pc.onconnectionstatechange = () => {
      log(`WebRTC: connection state → ${pc.connectionState}`);
      if (pc.connectionState === "failed") rejectClean(new Error("WebRTC connection failed"));
    };
    pc.oniceconnectionstatechange = () => {
      log(`WebRTC: ICE connection state → ${pc.iceConnectionState}`);
      if (pc.iceConnectionState === "checking") stage("Checking network paths (ICE)");
      if (pc.iceConnectionState === "connected" || pc.iceConnectionState === "completed") {
        stage("Network path found; securing connection and opening data channel");
      }
      if (pc.iceConnectionState === "failed") rejectClean(new Error("WebRTC network path checks failed"));
    };

    // Send ICE candidates.
    pc.onicecandidate = (event) => {
      if (event.candidate) {
        if (settled) return;
        log(`WebRTC: local ICE candidate type: ${event.candidate.type || "unknown"}`);
        sigClient.send("candidate", {
          candidate: event.candidate.candidate,
          sdpMid: event.candidate.sdpMid,
          sdpMLineIndex: event.candidate.sdpMLineIndex,
        });
      }
    };

    // A candidate can arrive before its SDP description, or while the
    // browser is still applying that description.
    const pendingCandidates: RTCIceCandidateInit[] = [];
    let remoteDescriptionSet = false;
    function addCandidate(candidate: RTCIceCandidateInit): void {
      pc.addIceCandidate(candidate).catch(() => {});
    }
    async function setRemoteDescription(description: RTCSessionDescriptionInit): Promise<void> {
      await pc.setRemoteDescription(description);
      remoteDescriptionSet = true;
      for (const candidate of pendingCandidates) addCandidate(candidate);
      pendingCandidates.length = 0;
    }

    on("candidate", (env) => {
      const c = env.payload;
      log("WebRTC: received remote ICE candidate");
      const candidate = { candidate: c.candidate, sdpMid: c.sdpMid, sdpMLineIndex: c.sdpMLineIndex };
      if (remoteDescriptionSet) addCandidate(candidate);
      else if (pendingCandidates.length < MAX_EARLY_ICE_CANDIDATES) pendingCandidates.push(candidate);
    });

    if (isSender) {
      stage("Creating connection offer");
      // Sender creates data channel and offer.
      const dc = pc.createDataChannel(DATA_CHANNEL_LABEL, {
        ordered: true,
      });
      dc.binaryType = "arraybuffer";
      addBufferHint(pc);

      dc.onopen = () => {
        log("WebRTC: data channel open");
        onStatus?.("WebRTC", "connected");
        sigClient.send("connected", {});
        resolveClean({ dc, pc });
      };

      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .then(() => waitForGathering())
        .then(() => {
          if (settled) return;
          stage("Waiting for receiver's answer");
          sigClient.send("offer", {
            sdp: pc.localDescription!.sdp,
            type: pc.localDescription!.type,
          });
        })
        .catch(rejectClean);

      // Wait for answer.
      on("answer", (env) => {
        stage("Applying receiver's answer");
        setRemoteDescription({ sdp: env.payload.sdp, type: env.payload.type }).catch(rejectClean);
      });
    } else {
      stage("Waiting for sender's offer");
      // Receiver waits for data channel.
      pc.ondatachannel = (event) => {
        const dc = event.channel;
        dc.binaryType = "arraybuffer";
        dc.onopen = () => {
          log("WebRTC: data channel open");
          onStatus?.("WebRTC", "connected");
          sigClient.send("connected", {});
          resolveClean({ dc, pc });
        };
      };

      // Wait for offer.
      on("offer", async (env) => {
        stage("Applying sender's offer");
        try {
          await setRemoteDescription({ sdp: env.payload.sdp, type: env.payload.type });
          if (settled) return;
          stage("Creating connection answer");
          const answer = await pc.createAnswer();
          await pc.setLocalDescription(answer);
          await waitForGathering();
          if (settled) return;
          stage("Checking network paths (ICE)");
          sigClient.send("answer", {
            sdp: pc.localDescription!.sdp,
            type: pc.localDescription!.type,
          });
        } catch (err) {
          rejectClean(err);
        }
      });
    }

    // Timeout.
    timer = setTimeout(() => {
      rejectClean(new Error("WebRTC connection timed out"));
    }, timeoutMs);
  });
}
