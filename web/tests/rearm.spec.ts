// SPDX-License-Identifier: MIT

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import net from "node:net";
import { join } from "node:path";
import type { Page } from "@playwright/test";
import { test, expect } from "./fixtures";
import { flushDiagnostics, maybeConfirmBrowserDownload, receiveToDisk, trackForDiagnostics, verifyDisk } from "./helpers";

test.afterEach(async ({}, testInfo) => { await flushDiagnostics(testInfo); });

// A server past its post-start window, so an unknown session is a plain
// "not found" rather than a retry hint.
async function withSettledServer<T>(fn: (baseURL: string) => Promise<T>): Promise<T> {
  const state = JSON.parse(readFileSync(join(__dirname, "../.pw-state.json"), "utf8"));
  const listener = net.createServer();
  await new Promise<void>(resolve => listener.listen(0, "127.0.0.1", resolve));
  const port = (listener.address() as net.AddressInfo).port;
  await new Promise<void>(resolve => listener.close(() => resolve()));
  const url = `http://127.0.0.1:${port}`;
  const server = spawn(state.serverBin, ["-addr", `127.0.0.1:${port}`, "-base-url", url, "-sender-grace", "1s"], { stdio: "ignore" });
  const exited = new Promise<void>(resolve => { server.once("exit", () => resolve()); server.once("error", () => resolve()); });
  try {
    await expect.poll(async () => (await fetch(`${url}/health`).catch(() => null))?.ok, { timeout: 10_000 }).toBe(true);
    await new Promise(resolve => setTimeout(resolve, 1500));
    return await fn(url);
  } finally { server.kill(); await exited; }
}

// Test-only hooks: remember WebSockets so a test can sever them, and slow key
// imports (while __slowKeys is set) so a handshake can be interrupted midway.
async function instrument(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const w = window as any;
    w.__sockets = [];
    const Native = WebSocket;
    w.WebSocket = class extends Native {
      constructor(url: string | URL, protocols?: string | string[]) {
        super(url, protocols);
        w.__sockets.push(this);
      }
    };
    const native = crypto.subtle.importKey.bind(crypto.subtle);
    (crypto.subtle as any).importKey = async (...args: any[]) => {
      if (w.__slowKeys) await new Promise(resolve => setTimeout(resolve, 1500));
      return (native as any)(...args);
    };
    // Record every status line so a transient message cannot be missed.
    w.__statuses = [];
    document.addEventListener("DOMContentLoaded", () => {
      const el = document.querySelector(".status-text");
      if (!el) return;
      new MutationObserver(() => { if (el.textContent) w.__statuses.push(el.textContent); })
        .observe(el, { childList: true, characterData: true, subtree: true });
    });
  });
}

async function startSender(page: Page, content: Buffer, name: string): Promise<{ code: string; shareUrl: string }> {
  await instrument(page);
  await page.goto("/");
  await page.locator(".file-input").setInputFiles({ name, mimeType: "application/octet-stream", buffer: content });
  await expect(page.locator(".share-url")).toBeVisible({ timeout: 10_000 });
  const shareUrl = (await page.locator(".share-url").textContent())!;
  return { code: new URL(shareUrl).hash.slice(1), shareUrl };
}

async function expectReceived(receiver: Page, content: Buffer): Promise<void> {
  await expect(receiver.locator(".complete")).toBeVisible({ timeout: 30_000 });
  await verifyDisk(receiver, content.length, createHash("sha256").update(content).digest("hex"));
}

async function receive(page: Page, code: string): Promise<void> {
  await receiveToDisk(page);
  await page.goto(`/r#${code}`);
  await maybeConfirmBrowserDownload(page);
}

// A joiner that knows only the session ID. It retries until the session admits
// it (the sender may still be re-arming), then misbehaves as asked.
async function stranger(page: Page, sessionId: string, mode: "garbage" | "leave"): Promise<void> {
  await page.evaluate(({ sessionId, mode }) => new Promise<void>((resolve, reject) => {
    const deadline = Date.now() + 20_000;
    const attempt = () => {
      if (Date.now() > deadline) { reject(new Error("stranger could not join")); return; }
      const ws = new WebSocket(`${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/ws`);
      let joined = false;
      ws.onopen = () => ws.send(JSON.stringify({ type: "join", payload: { version: 2, sessionId, clientType: "browser" } }));
      ws.onmessage = event => {
        const env = JSON.parse(event.data);
        if (joined) return;
        if (env.type === "welcome") {
          joined = true;
          if (mode === "leave") ws.close();
          else ws.send(JSON.stringify({ type: "crypto", payload: { publicKey: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))) } }));
          resolve();
        } else if (env.type === "error") {
          ws.close();
          setTimeout(attempt, 300);
        }
      };
      ws.onerror = () => { if (!joined) setTimeout(attempt, 300); };
    };
    attempt();
  }), { sessionId, mode });
}

test("a receiver that leaves mid-handshake does not burn the link", async ({ browser }) => {
  const senderContext = await browser.newContext();
  const firstContext = await browser.newContext();
  const secondContext = await browser.newContext();
  const sender = await senderContext.newPage();
  const first = await firstContext.newPage();
  const second = await secondContext.newPage();
  trackForDiagnostics(second, "receiver");
  try {
    const content = Buffer.from("second time lucky ".repeat(4000));
    const { code, shareUrl } = await startSender(sender, content, "rearm.bin");
    await sender.evaluate(() => { (window as any).__slowKeys = true; });
    await receive(first, code);
    await expect(sender.locator(".status-text")).toContainText("Exchanging encryption keys", { timeout: 10_000 });
    await new Promise(resolve => setTimeout(resolve, 700));
    await first.close();

    await expect(sender.locator(".status-text")).toContainText("receiver disconnected before the transfer started", { timeout: 15_000 });
    await expect(sender.locator(".share-url")).toBeVisible({ timeout: 10_000 });
    expect(await sender.locator(".share-url").textContent()).toBe(shareUrl);
    await expect(sender.locator(".error-message")).toHaveCount(0);
    await sender.evaluate(() => { (window as any).__slowKeys = false; });

    await receive(second, code);
    await expectReceived(second, content);
    await expect(sender.locator(".complete")).toBeVisible({ timeout: 30_000 });
  } finally {
    await senderContext.close();
    await firstContext.close();
    await secondContext.close();
  }
});

test("a stranger who sends garbage crypto cannot burn the link", async ({ browser }) => {
  const senderContext = await browser.newContext();
  const strangerContext = await browser.newContext();
  const receiverContext = await browser.newContext();
  const sender = await senderContext.newPage();
  const evil = await strangerContext.newPage();
  const receiver = await receiverContext.newPage();
  trackForDiagnostics(receiver, "receiver");
  try {
    const content = Buffer.from("not for strangers ".repeat(3000));
    const { code, shareUrl } = await startSender(sender, content, "stranger.bin");
    await evil.goto("/");
    await stranger(evil, code.split("-")[0], "garbage");
    await expect(sender.locator(".status-text")).toContainText("receiver disconnected before the transfer started", { timeout: 15_000 });
    expect(await sender.locator(".share-url").textContent()).toBe(shareUrl);

    await receive(receiver, code);
    await expectReceived(receiver, content);
    await expect(sender.locator(".complete")).toBeVisible({ timeout: 30_000 });
  } finally {
    await senderContext.close();
    await strangerContext.close();
    await receiverContext.close();
  }
});

test("after five re-arms the link is cancelled", async ({ browser }) => {
  test.setTimeout(120_000);
  await withSettledServer(async baseURL => {
    const senderContext = await browser.newContext({ baseURL });
    const strangerContext = await browser.newContext({ baseURL });
    const lateContext = await browser.newContext({ baseURL });
    const sender = await senderContext.newPage();
    const evil = await strangerContext.newPage();
    const late = await lateContext.newPage();
    try {
      const rearmLogs: string[] = [];
      sender.on("console", message => { if (message.text().includes("re-arming link")) rearmLogs.push(message.text()); });
      const { code } = await startSender(sender, Buffer.from("burn me"), "burn.bin");
      await evil.goto("/");
      const sessionId = code.split("-")[0];
      for (let i = 0; i < 6; i++) {
        await stranger(evil, sessionId, "leave");
        if (i < 5) {
          // Wait for this join's re-arm cycle to finish before the next joiner.
          await expect.poll(() => rearmLogs.length, { timeout: 15_000 }).toBe(i + 1);
          await expect(sender.locator(".share-display")).toBeVisible({ timeout: 15_000 });
          await expect(sender.locator(".status-text")).toContainText("Waiting for receiver", { timeout: 15_000 });
        }
      }
      await expect(sender.locator(".error-message")).toBeVisible({ timeout: 15_000 });
      expect(rearmLogs.length).toBe(5);

      await receive(late, code);
      const error = late.locator(".error-message");
      await expect(error).toBeVisible({ timeout: 15_000 });
      await expect(error).toContainText(/not found|closed|expired/i);
    } finally {
      await senderContext.close();
      await strangerContext.close();
      await lateContext.close();
    }
  });
});

test("a receiver reconnects by itself when the sender drops its pairing", async ({ browser }) => {
  const senderContext = await browser.newContext();
  const receiverContext = await browser.newContext();
  const sender = await senderContext.newPage();
  const receiver = await receiverContext.newPage();
  await instrument(receiver);
  trackForDiagnostics(receiver, "receiver");
  try {
    const content = Buffer.from("auto retry ".repeat(4000));
    const { code } = await startSender(sender, content, "retry.bin");
    await sender.evaluate(() => { (window as any).__slowKeys = true; });
    await receive(receiver, code);
    await expect(sender.locator(".status-text")).toContainText("Exchanging encryption keys", { timeout: 10_000 });
    await new Promise(resolve => setTimeout(resolve, 700));
    await sender.evaluate(() => { for (const ws of (window as any).__sockets) ws.close(); });
    await sender.evaluate(() => { (window as any).__slowKeys = false; });

    await expectReceived(receiver, content);
    const statuses: string[] = await receiver.evaluate(() => (window as any).__statuses);
    expect(statuses.some(s => s.includes("Reconnecting"))).toBe(true);
    await expect(sender.locator(".complete")).toBeVisible({ timeout: 30_000 });
  } finally {
    await senderContext.close();
    await receiverContext.close();
  }
});
