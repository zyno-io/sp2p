// SPDX-License-Identifier: MIT

import type { Api, AppInfo, OpenResult } from "./api";
import { el, renderLink, renderTransfer } from "./cards";
import type { Ctx } from "./cards";
import { Store } from "./store";
import type { Item } from "./store";

function $<T extends HTMLElement>(id: string): T {
  const e = document.getElementById(id);
  if (!e) throw new Error(`missing #${id}`);
  return e as T;
}

interface Rendered {
  rev: number;
  node: HTMLElement;
}

export async function start(api: Api): Promise<void> {
  const store = new Store();
  const cards = $<HTMLElement>("cards");
  const notice = $<HTMLElement>("notice");
  const empty = $<HTMLElement>("empty");
  const rendered = new Map<string, Rendered>();

  let info: AppInfo = { version: "", coreVersion: "", server: "", platform: "darwin", downloadsDir: "" };
  const ctx: Ctx = {
    api,
    get info() {
      return info;
    },
    notify(message: string) {
      notice.textContent = message;
      notice.classList.toggle("hidden", message === "");
    },
  };

  function itemKey(it: Item): string {
    return it.kind === "link" ? `l:${it.link.id}` : `t:${it.transfer.id}`;
  }

  function render(): void {
    const items = store.items();
    const live = new Set<string>();
    let prev: Element | null = null;
    for (const it of items) {
      const key = itemKey(it);
      live.add(key);
      const rev = it.kind === "link" ? it.link.rev : it.transfer.rev;
      let r = rendered.get(key);
      if (!r || r.rev !== rev) {
        const node = it.kind === "link" ? renderLink(it.link, ctx) : renderTransfer(it.transfer, ctx);
        if (r) r.node.replaceWith(node);
        r = { rev, node };
        rendered.set(key, r);
      }
      // Keep DOM order equal to item order with minimal moves.
      const want: Element | null = prev ? prev.nextElementSibling : cards.firstElementChild;
      if (want !== r.node) cards.insertBefore(r.node, want);
      prev = r.node;
    }
    for (const [key, r] of rendered) {
      if (!live.has(key)) {
        r.node.remove();
        rendered.delete(key);
      }
    }
    empty.classList.toggle("hidden", items.length > 0);
  }

  // ─── Update banner (hidden for the session after "Later") ─
  const banner = $<HTMLElement>("update-banner");
  let updateDismissed = false;
  function renderBanner(): void {
    const v = store.update;
    banner.classList.toggle("hidden", updateDismissed || v === "");
    if (v) $("update-text").textContent = `SP2P ${v} is available.`;
  }
  $("update-download").addEventListener("click", () => void act(api.openUpdate()));
  $("update-later").addEventListener("click", () => {
    updateDismissed = true;
    renderBanner();
  });

  // Subscribe first, then snapshot: events racing the snapshot are merged by rev.
  let ready = false;
  api.onState((ev) => {
    store.applyEvent(ev);
    if (ready) {
      render();
      renderBanner();
    }
  });

  // ─── Send panel ──────────────────────────────────────────
  const act = (p: Promise<unknown>) => p.catch(() => ctx.notify("Something went wrong."));
  $("choose-files").addEventListener("click", () => {
    ctx.notify("");
    void act(api.pickFilesAndSend());
  });
  $("choose-folder").addEventListener("click", () => {
    ctx.notify("");
    void act(api.pickFolderAndSend());
  });

  // ─── Receive panel ───────────────────────────────────────
  const input = $<HTMLInputElement>("receive-input");
  const form = $<HTMLFormElement>("receive-form");
  const recvError = $<HTMLElement>("receive-error");

  function showOpenResult(r: OpenResult): void {
    recvError.textContent = r.errorCode ? r.errorMessage || "That isn't a valid sp2p link or code." : "";
    recvError.classList.toggle("hidden", !r.errorCode);
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const value = input.value.trim();
    if (!value) return;
    input.value = "";
    api.openLink(value).then(showOpenResult, () => ctx.notify("Something went wrong."));
  });

  function paste(): void {
    api.pasteLink().then(showOpenResult, () => ctx.notify("Something went wrong."));
  }
  $("paste-btn").addEventListener("click", paste);

  // Global paste: the clipboard is only read through the native side.
  document.addEventListener("keydown", (e) => {
    if (e.key.toLowerCase() !== "v" || !(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey) return;
    const a = document.activeElement;
    if (a instanceof HTMLInputElement || a instanceof HTMLTextAreaElement) return;
    e.preventDefault();
    paste();
  });

  // ─── Initial state ───────────────────────────────────────
  try {
    info = await api.appInfo();
  } catch {
    // Keep the defaults; platform-specific labels fall back to macOS wording.
  }
  const foot = $<HTMLElement>("footer-info");
  foot.textContent = "";
  foot.appendChild(el("span", "footer-brand", "SP2P"));
  if (info.version) foot.appendChild(el("span", undefined, `v${info.version}`));
  if (info.server) foot.appendChild(el("span", undefined, `Server: ${info.server}`));

  try {
    store.applySnapshot(await api.snapshot());
  } catch {
    ctx.notify("Couldn't load the current state.");
  }
  ready = true;
  render();
  renderBanner();
  document.documentElement.dataset.ready = "1";
}
