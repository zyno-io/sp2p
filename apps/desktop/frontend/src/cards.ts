// SPDX-License-Identifier: MIT

import type { Api, AppInfo, LinkState, TransferState } from "./api";
import { describe, formatDuration, formatExpiry, formatSize, percent } from "./format";
import { drawQR } from "./qr";
import { isFinishing, methodLabel, secondsLeft, stepDetail, stepStatus, stepTitle, STEPS } from "./steps";
import type { StepStatus } from "./steps";

export interface Ctx {
  api: Api;
  info: AppInfo;
  notify(message: string): void;
}

// Copy for service-level error codes (the Go side owns the rest).
const serviceCopy: Record<string, string> = {
  stale_preview: "The details changed. Review them and try again.",
  invalid_state: "That can't be done right now.",
  invalid_destination: "That folder can't be used.",
  not_found: "That item is gone.",
  too_many: "Too many open links. Dismiss some first.",
};

export function serviceMessage(code: string): string {
  return serviceCopy[code] ?? "Something went wrong.";
}

// ─── DOM helpers (textContent only, never innerHTML) ───────────────

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (className) e.className = className;
  if (text !== undefined) e.appendChild(document.createTextNode(text));
  return e;
}

type Variant = "primary" | "plain";

function button(label: string, variant: Variant, onClick: () => void): HTMLButtonElement {
  const b = el("button", variant === "primary" ? "btn btn-primary" : "btn", label);
  b.type = "button";
  b.addEventListener("click", onClick);
  return b;
}

// run executes an action and surfaces failures through the notice area.
function run(ctx: Ctx, p: Promise<unknown>): void {
  p.catch(() => ctx.notify("Something went wrong."));
}

function card(extra: string): HTMLElement {
  return el("section", `card ${extra}`);
}

function header(kicker: string, title: string, sub?: string): HTMLElement {
  const h = el("div", "card-head");
  h.appendChild(el("p", "card-kicker", kicker));
  h.appendChild(el("h2", "card-title", title));
  if (sub) h.appendChild(el("p", "card-sub", sub));
  return h;
}

function actions(...buttons: HTMLButtonElement[]): HTMLElement {
  const a = el("div", "card-actions");
  for (const b of buttons) a.appendChild(b);
  return a;
}

function errorBlock(message: string, detail: string): HTMLElement {
  const box = el("div", "error-message");
  box.setAttribute("role", "alert");
  box.appendChild(el("p", "error-text", message));
  if (detail) {
    // The technical cause, collapsed: useful when reporting a problem, not
    // something the user needs to read.
    const d = el("details", "error-detail");
    d.appendChild(el("summary", undefined, "Details"));
    d.appendChild(el("p", undefined, detail));
    box.appendChild(d);
  }
  return box;
}

function verifyBlock(code: string, compact: boolean): HTMLElement {
  const v = el("div", compact ? "verify-code verify-compact" : "verify-code");
  v.appendChild(el("span", "verify-label", "Verification code"));
  v.appendChild(el("code", undefined, code));
  return v;
}

const SPOKEN: Record<StepStatus, string> = {
  pending: "not started",
  active: "in progress",
  done: "done",
  error: "failed",
};

function stepRow(status: StepStatus, title: string, detail: string): HTMLElement {
  const row = el("li", `step step-${status}`);
  row.appendChild(el("span", "step-title", title));
  row.appendChild(el("span", "sr-only", ` (${SPOKEN[status]})`));
  if (detail) row.appendChild(el("span", "step-detail", detail));
  return row;
}

// stepList shows every stage, with the verification code under the key
// exchange that produced it.
function stepList(t: TransferState): HTMLElement {
  const list = el("ol", "step-list");
  for (const step of STEPS) {
    const status = stepStatus(step, t);
    const row = stepRow(status, stepTitle(step, t, status), stepDetail(step, t, status));
    if (step === "keys" && t.verifyCode && t.status !== "failed") {
      row.appendChild(verifyBlock(t.verifyCode, true));
      row.appendChild(el("span", "step-detail", "Check that this code matches on the other side."));
    }
    list.appendChild(row);
  }
  return list;
}

// ─── Link cards (receive, before accept) ───────────────────────────

export function renderLink(l: LinkState, ctx: Ctx): HTMLElement {
  switch (l.status) {
    case "loading": {
      const c = card("card-link");
      c.appendChild(header("Incoming link", "Fetching details…", l.host));
      c.appendChild(actions(button("Decline", "plain", () => run(ctx, ctx.api.declineLink(l.id)))));
      return c;
    }
    case "ready":
      return renderReadyLink(l, ctx);
    case "unavailable":
      return renderUnavailableLink(l, ctx);
    default: {
      const c = card("card-link card-failed");
      c.appendChild(header("Incoming link", "Can't open this link", l.host));
      c.appendChild(errorBlock(l.errorMessage, l.errorDetail));
      c.appendChild(actions(button("Dismiss", "plain", () => run(ctx, ctx.api.dismiss(l.id)))));
      return c;
    }
  }
}

function destRow(l: LinkState, ctx: Ctx): HTMLElement {
  const row = el("div", "dest-row");
  row.appendChild(el("span", "dest-label", "Save to:"));
  row.appendChild(el("span", "dest-path", l.destDir));
  row.appendChild(button("Change…", "plain", () => run(ctx, ctx.api.pickDestination(l.id))));
  return row;
}

function accept(l: LinkState, ctx: Ctx): void {
  ctx.api
    .acceptLink(l.id, l.previewRev)
    .then((r) => {
      if (r.errorCode) ctx.notify(serviceMessage(r.errorCode));
    })
    .catch(() => ctx.notify("Something went wrong."));
}

function renderReadyLink(l: LinkState, ctx: Ctx): HTMLElement {
  const c = card("card-link confirm-card");
  const meta = describe(l.size, l.isFolder, l.fileCount);
  c.appendChild(header("Ready to receive", l.name, `${meta ? meta + " · " : ""}from ${l.host}`));
  if (!l.defaultServer) {
    const w = el(
      "p",
      "legacy-warning",
      `This link uses another server: ${l.host}. Only continue if you trust it.`,
    );
    w.setAttribute("role", "status");
    c.appendChild(w);
  }
  if (!l.postQuantum) {
    const w = el(
      "p",
      "legacy-warning",
      "This sender uses legacy encryption without post-quantum protection.",
    );
    w.setAttribute("role", "status");
    c.appendChild(w);
  }
  c.appendChild(destRow(l, ctx));
  c.appendChild(
    actions(
      button("Accept", "primary", () => accept(l, ctx)),
      button("Decline", "plain", () => run(ctx, ctx.api.declineLink(l.id))),
    ),
  );
  return c;
}

function renderUnavailableLink(l: LinkState, ctx: Ctx): HTMLElement {
  const c = card("card-link");
  c.appendChild(header("Incoming link", "Details unavailable", l.host));
  c.appendChild(errorBlock(l.errorMessage, l.errorDetail));
  if (l.destDir) c.appendChild(destRow(l, ctx));
  c.appendChild(
    actions(
      button("Retry", "plain", () => run(ctx, ctx.api.retryPreview(l.id))),
      button("Accept anyway", "primary", () => accept(l, ctx)),
      button("Decline", "plain", () => run(ctx, ctx.api.declineLink(l.id))),
    ),
  );
  return c;
}

// ─── Transfer cards ────────────────────────────────────────────────

export function renderTransfer(t: TransferState, ctx: Ctx): HTMLElement {
  const send = t.kind === "send";
  const kicker = send ? "Sending" : "Receiving";
  const cancel = () => run(ctx, ctx.api.cancel(t.id));
  const dismiss = () => run(ctx, ctx.api.dismiss(t.id));
  const meta = describe(t.size, t.isFolder, t.fileCount);

  switch (t.status) {
    case "preparing":
    case "connecting":
    case "transferring": {
      const c = card("card-transfer");
      c.appendChild(header(kicker, t.name || "Connecting…", meta));
      c.appendChild(stepList(t));
      if (t.status === "transferring") c.appendChild(progressBlock(t));
      c.appendChild(actions(button("Cancel", "plain", cancel)));
      return c;
    }
    case "waiting":
      return renderWaiting(t, ctx, meta);
    case "approval": {
      const c = card("card-transfer confirm-card");
      const a = t.approval;
      const parts: string[] = [];
      if (a) {
        parts.push(a.size >= 0 ? formatSize(a.size) : "unknown size");
        if (a.isFolder || a.fileCount > 1) {
          parts.push(`${a.fileCount} ${a.fileCount === 1 ? "file" : "files"}`);
        }
      }
      c.appendChild(header("Incoming transfer", a ? a.name : t.name, parts.join(" · ")));
      c.appendChild(el("p", "status-text", "Do you want to accept this transfer?"));
      if (t.verifyCode) c.appendChild(verifyBlock(t.verifyCode, true));
      c.appendChild(
        actions(
          button("Accept", "primary", () => run(ctx, ctx.api.approve(t.id, true))),
          button("Decline", "plain", () => run(ctx, ctx.api.approve(t.id, false))),
        ),
      );
      return c;
    }
    case "relay": {
      const c = card("card-transfer");
      c.appendChild(header(kicker, t.name, meta));
      const w = el(
        "p",
        "legacy-warning",
        "No direct connection. Send through the relay? Data stays end-to-end encrypted.",
      );
      w.setAttribute("role", "status");
      c.appendChild(w);
      c.appendChild(
        actions(
          button("Use relay", "primary", () => run(ctx, ctx.api.answerRelay(t.id, true))),
          button("Don't", "plain", () => run(ctx, ctx.api.answerRelay(t.id, false))),
        ),
      );
      return c;
    }
    case "done":
      return renderDone(t, ctx, dismiss);
    default: {
      // failed or cancelled
      const c = card("card-transfer card-failed");
      c.appendChild(header(kicker, t.name || (send ? "Send" : "Receive"), meta));
      if (t.status === "cancelled" && !t.errorMessage) {
        c.appendChild(el("p", "status-text", "Cancelled."));
      } else {
        c.appendChild(errorBlock(t.errorMessage, t.errorDetail));
        if (t.status === "failed") c.appendChild(stepList(t));
      }
      c.appendChild(actions(button("Dismiss", "plain", dismiss)));
      return c;
    }
  }
}

function renderWaiting(t: TransferState, ctx: Ctx, meta: string): HTMLElement {
  const c = card("card-transfer");
  c.appendChild(header("Sharing", t.name, meta));

  if (t.signaling) {
    const b = el(
      "p",
      "legacy-warning banner",
      t.signaling === "reconnecting"
        ? "Reconnecting to the server. The link may not work until it is back."
        : `Server connection: ${t.signaling}`,
    );
    b.setAttribute("role", "status");
    c.appendChild(b);
  }

  const body = el("div", "share-body");
  const qrWrap = el("div", "qr-wrap");
  const canvas = el("canvas", "qr-canvas");
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label", "QR code for the share link");
  qrWrap.appendChild(canvas);
  body.appendChild(qrWrap);
  drawQR(canvas, t.shareUrl);

  const side = el("div", "share-side");
  const box = el("button", "copy-box copy-box-url");
  box.type = "button";
  box.appendChild(el("code", undefined, t.shareUrl));
  const hint = el("span", "copy-hint", "Click to copy");
  box.appendChild(hint);
  const copy = () => {
    ctx.api
      .copyLink(t.id)
      .then(() => {
        box.classList.add("copied");
        hint.textContent = "Copied";
      })
      .catch(() => ctx.notify("Couldn't copy the link."));
  };
  box.addEventListener("click", copy);
  side.appendChild(box);
  const expires = formatExpiry(t.expiresMs);
  const waiting = el("ol", "step-list");
  waiting.appendChild(
    stepRow(
      "active",
      "Waiting for the receiver",
      `Keep SP2P open.${expires ? ` The link expires ${expires}.` : ""}`,
    ),
  );
  side.appendChild(waiting);
  if (t.rearm) {
    const n = el(
      "p",
      "legacy-warning",
      `A receiver failed to connect; the link still works (${t.rearm.attempt}/${t.rearm.max}).`,
    );
    n.setAttribute("role", "status");
    side.appendChild(n);
  }
  body.appendChild(side);
  c.appendChild(body);

  c.appendChild(
    actions(
      button("Copy link", "plain", copy),
      button("Stop sharing", "plain", () => run(ctx, ctx.api.cancel(t.id))),
    ),
  );
  return c;
}

// progressBlock always has the same elements (empty when unknown), so a
// running card can be updated in place; see patchCard.
function progressBlock(t: TransferState): HTMLElement {
  const box = el("div", "progress-block");
  const known = t.total > 0;
  const pct = percent(t.done, t.total);
  const left = isFinishing(t) ? 0 : secondsLeft(t);
  const speed = isFinishing(t) || t.speedBps <= 0 ? "" : `${formatSize(t.speedBps)}/s`;

  const top = el("div", "progress-row");
  top.appendChild(el("span", "progress-pct", known ? `${pct}%` : ""));
  top.appendChild(el("span", "progress-info", left > 0 ? `${formatDuration(left * 1000)} left` : ""));
  box.appendChild(top);

  const bar = el("div", "progress-bar");
  bar.setAttribute("role", "progressbar");
  bar.setAttribute("aria-label", "Transfer progress");
  if (known) {
    bar.setAttribute("aria-valuemin", "0");
    bar.setAttribute("aria-valuemax", "100");
    bar.setAttribute("aria-valuenow", String(pct));
  }
  const fill = el("div", "progress-bar-fill");
  fill.style.width = known ? `${pct}%` : "100%"; // CSSOM, allowed under style-src 'self'
  bar.appendChild(fill);
  box.appendChild(bar);

  const bottom = el("div", "progress-row");
  bottom.appendChild(
    el("span", "progress-info", known ? `${formatSize(t.done)} of ${formatSize(t.total)}` : formatSize(t.done)),
  );
  bottom.appendChild(el("span", "progress-info", speed));
  box.appendChild(bottom);
  return box;
}

// patchCard updates a running card to match next, keeping its elements.
// Progress arrives about ten times a second: replacing the card each time would
// restart its animations and drop a click on Cancel that spans an update. It
// returns false, changing nothing, when the two differ in structure.
export function patchCard(node: HTMLElement, next: HTMLElement): boolean {
  if (!sameShape(node, next)) return false;
  patch(node, next);
  return true;
}

function sameShape(a: Node, b: Node): boolean {
  if (a.nodeName !== b.nodeName || a.childNodes.length !== b.childNodes.length) return false;
  return [...a.childNodes].every((c, i) => sameShape(c, b.childNodes[i]));
}

function patch(a: Node, b: Node): void {
  if (a.nodeType === Node.TEXT_NODE) {
    if (a.nodeValue !== b.nodeValue) a.nodeValue = b.nodeValue;
    return;
  }
  if (a instanceof HTMLElement && b instanceof HTMLElement) {
    if (a.className !== b.className) a.className = b.className;
    if (a.style.width !== b.style.width) a.style.width = b.style.width;
    const now = b.getAttribute("aria-valuenow");
    if (now !== null && a.getAttribute("aria-valuenow") !== now) a.setAttribute("aria-valuenow", now);
  }
  a.childNodes.forEach((c, i) => patch(c, b.childNodes[i]));
}

// summary lists what a finished transfer moved, how fast and over which route.
function summary(t: TransferState): HTMLElement {
  const list = el("dl", "summary");
  const row = (label: string, value: string) => {
    if (!value) return;
    list.appendChild(el("dt", undefined, label));
    list.appendChild(el("dd", undefined, value));
  };
  const method = methodLabel(t.method);
  row("Size", describe(t.done > 0 ? t.done : t.size, t.isFolder, t.fileCount));
  if (t.durationMs > 0) {
    row("Time", formatDuration(t.durationMs));
    if (t.done > 0) row("Average speed", `${formatSize(Math.floor((t.done * 1000) / t.durationMs))}/s`);
  }
  row("Connection", method && `${t.relayed ? "Relayed" : "Direct"} · ${method}`);
  return list;
}

function renderDone(t: TransferState, ctx: Ctx, dismiss: () => void): HTMLElement {
  const c = card("card-transfer complete-card");
  c.appendChild(el("div", "complete-check", "✓"));
  if (t.kind === "send") {
    c.appendChild(el("h2", "complete-title", `Sent ${t.name}`));
    c.appendChild(summary(t));
    c.appendChild(actions(button("Dismiss", "plain", dismiss)));
    return c;
  }
  c.appendChild(el("h2", "complete-title", `Saved ${t.name}`));
  if (t.savedPath) c.appendChild(el("p", "complete-name", t.savedPath));
  c.appendChild(summary(t));
  const label = ctx.info.platform === "windows" ? "Show in Explorer" : "Show in Finder";
  c.appendChild(
    actions(
      button(label, "plain", () => run(ctx, ctx.api.reveal(t.id))),
      button("Dismiss", "plain", dismiss),
    ),
  );
  return c;
}
