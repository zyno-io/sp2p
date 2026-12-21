// SPDX-License-Identifier: MIT

import type { Api, AppInfo, LinkState, TransferState } from "./api";
import { describe, formatDuration, formatExpiry, formatSize, percent } from "./format";
import { drawQR } from "./qr";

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
  if (text !== undefined) e.textContent = text;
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

function methodLabel(method: string): string {
  if (method === "tcp") return "Direct TCP";
  if (method === "webrtc") return "WebRTC";
  return "";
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
    case "preparing": {
      const c = card("card-transfer");
      c.appendChild(
        header(kicker, t.fileCount > 0 ? `Preparing ${t.fileCount} items…` : "Preparing…", t.name),
      );
      c.appendChild(actions(button("Cancel", "plain", cancel)));
      return c;
    }
    case "waiting":
      return renderWaiting(t, ctx, meta);
    case "connecting": {
      const c = card("card-transfer");
      const peer = t.peerType ? `Connected to ${t.peerType}` : "Connecting…";
      c.appendChild(header(kicker, t.name || peer, [peer, meta].filter(Boolean).join(" · ")));
      if (t.verifyCode) {
        c.appendChild(verifyBlock(t.verifyCode, false));
        c.appendChild(el("p", "status-text", "Check that this code matches on the other side."));
      }
      c.appendChild(actions(button("Cancel", "plain", cancel)));
      return c;
    }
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
    case "transferring":
      return renderProgress(t, ctx, kicker, meta, cancel);
    case "done":
      return renderDone(t, ctx, meta, dismiss);
    default: {
      // failed or cancelled
      const c = card("card-transfer card-failed");
      c.appendChild(header(kicker, t.name || (send ? "Send" : "Receive"), meta));
      if (t.status === "cancelled" && !t.errorMessage) {
        c.appendChild(el("p", "status-text", "Cancelled."));
      } else {
        c.appendChild(errorBlock(t.errorMessage, t.errorDetail));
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
  side.appendChild(el("p", "status-text", "Waiting for the receiver. Keep SP2P open."));
  const expires = formatExpiry(t.expiresMs);
  if (expires) side.appendChild(el("p", "status-text", `The link expires ${expires}.`));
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

function renderProgress(
  t: TransferState,
  ctx: Ctx,
  kicker: string,
  meta: string,
  cancel: () => void,
): HTMLElement {
  void ctx;
  const c = card("card-transfer");
  const head = header(kicker, t.name, meta);
  const badge = methodLabel(t.method);
  if (badge) head.appendChild(el("span", "method-badge", badge));
  if (t.relayed) head.appendChild(el("span", "method-badge method-badge-relayed", "Relayed"));
  c.appendChild(head);

  const total = t.total > 0 ? t.total : t.size;
  const pct = percent(t.done, total);
  const bar = el("div", "progress-bar");
  bar.setAttribute("role", "progressbar");
  bar.setAttribute("aria-valuemin", "0");
  bar.setAttribute("aria-valuemax", "100");
  bar.setAttribute("aria-valuenow", String(pct));
  const fill = el("div", "progress-bar-fill");
  fill.style.width = `${pct}%`; // CSSOM, allowed under style-src 'self'
  bar.appendChild(fill);
  c.appendChild(bar);
  c.appendChild(
    el(
      "p",
      "progress-info",
      total > 0 ? `${formatSize(t.done)} of ${formatSize(total)} · ${pct}%` : formatSize(t.done),
    ),
  );
  if (t.verifyCode) c.appendChild(verifyBlock(t.verifyCode, true));
  c.appendChild(actions(button("Cancel", "plain", cancel)));
  return c;
}

function renderDone(t: TransferState, ctx: Ctx, meta: string, dismiss: () => void): HTMLElement {
  const c = card("card-transfer complete-card");
  c.appendChild(el("div", "complete-check", "✓"));
  if (t.kind === "send") {
    const detail = [t.size >= 0 ? formatSize(t.size) : "", t.durationMs > 0 ? `in ${formatDuration(t.durationMs)}` : ""]
      .filter(Boolean)
      .join(" ");
    c.appendChild(el("h2", "complete-title", `Sent ${t.name}`));
    if (detail) c.appendChild(el("p", "complete-name", `(${detail})`));
    c.appendChild(actions(button("Dismiss", "plain", dismiss)));
    return c;
  }
  c.appendChild(el("h2", "complete-title", `Saved ${t.name}`));
  if (t.savedPath) c.appendChild(el("p", "complete-name", t.savedPath));
  if (meta) c.appendChild(el("p", "complete-stats", meta));
  const label = ctx.info.platform === "windows" ? "Show in Explorer" : "Show in Finder";
  c.appendChild(
    actions(
      button(label, "plain", () => run(ctx, ctx.api.reveal(t.id))),
      button("Dismiss", "plain", dismiss),
    ),
  );
  return c;
}
