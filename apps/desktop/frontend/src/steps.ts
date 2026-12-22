// SPDX-License-Identifier: MIT

import type { TransferState } from "./api";

// The stages every transfer goes through, with the same wording as the iOS
// and Android apps.
export const STEPS = ["server", "peer", "keys", "route", "data"] as const;
export type Step = (typeof STEPS)[number];
export type StepStatus = "pending" | "active" | "done" | "error";

export function stepStatus(step: Step, t: TransferState): StepStatus {
  const at = Math.max(0, STEPS.indexOf(t.step as Step));
  const i = STEPS.indexOf(step);
  if (i < at) return "done";
  if (i > at) return "pending";
  return t.status === "failed" ? "error" : "active";
}

// isFinishing: everything is sent and the receiver is checking it, or this
// device is checking and saving what it received.
export function isFinishing(t: TransferState): boolean {
  return t.status === "transferring" && t.total > 0 && t.done >= t.total;
}

export function stepTitle(step: Step, t: TransferState, status: StepStatus): string {
  const send = t.kind === "send";
  const done = status === "done";
  switch (step) {
    case "server":
      return done ? "Connected to the server" : "Connecting to the server";
    case "peer":
      if (send) return done ? "Receiver joined" : "Waiting for the receiver";
      return done ? "Joined the sender" : "Joining the sender";
    case "keys":
      return done ? "Encryption keys exchanged" : "Exchanging encryption keys";
    case "route":
      if (!done) return "Establishing a connection";
      return t.relayed ? "Connected through a relay" : "Connected directly";
    case "data":
      if (isFinishing(t)) return send ? "Waiting for the receiver to verify" : "Verifying and saving";
      return send ? "Sending" : "Receiving";
  }
}

export function stepDetail(step: Step, t: TransferState, status: StepStatus): string {
  if (step === "peer") {
    if (status === "done") return peerLabel(t.peerType);
    if (status !== "active" || t.kind !== "receive") return "";
    if (t.signaling === "sender-reconnecting") return "The sender is reconnecting.";
    if (t.signaling === "waiting-for-sender") return "Waiting for the sender to come back online.";
    return "";
  }
  if (step === "route") {
    if (status === "done") return methodLabel(t.method);
    return status === "pending" ? "" : attemptsLabel(t);
  }
  return "";
}

function peerLabel(type: string): string {
  if (type === "browser") return "Using a web browser";
  if (type === "cli") return "Using an SP2P app or the command line";
  return "";
}

export function methodLabel(method: string): string {
  if (method === "tcp") return "TCP";
  if (method === "webrtc") return "WebRTC";
  return "";
}

// "Trying TCP and WebRTC" or "TCP failed · Trying WebRTC".
function attemptsLabel(t: TransferState): string {
  const methods = [
    { name: "TCP", state: t.tcpState },
    { name: "WebRTC", state: t.webrtcState },
  ];
  const named = (state: string) => methods.filter((m) => m.state === state).map((m) => m.name);
  const trying = named("trying");
  return [
    ...named("failed").map((n) => `${n} failed`),
    ...(trying.length ? [`Trying ${trying.join(" and ")}`] : []),
    ...named("connected").map((n) => `${n} connected`),
  ].join(" · ");
}

// secondsLeft at the current speed, or 0 when there is no useful estimate.
export function secondsLeft(t: TransferState): number {
  if (t.total <= t.done || t.speedBps < 1) return 0;
  const s = Math.ceil((t.total - t.done) / t.speedBps);
  return s < 360_000 ? s : 0;
}
