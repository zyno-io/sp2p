// SPDX-License-Identifier: MIT

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import net from "node:net";
import { join } from "node:path";
import type { BrowserContext, Page } from "@playwright/test";
import { test, expect } from "./fixtures";
import { flushDiagnostics, maybeConfirmBrowserDownload, receiveToDisk, trackForDiagnostics, verifyDisk } from "./helpers";

test.afterEach(async ({}, testInfo) => { await flushDiagnostics(testInfo); });

// Test-only hook: remember every WebSocket and the resume token the server
// issues, so a test can sever sockets and check the token never leaks. The
// production bundle exposes nothing like this.
// A server past its post-start window. Right after a start the server asks
// receivers to retry unknown sessions (links may still be restoring), which
// would mask the "link is gone" outcome these tests check.
async function withSettledServer<T>(fn: (baseURL: string) => Promise<T>, { settled = true } = {}): Promise<T> {
  const state = JSON.parse(readFileSync(join(__dirname, "../.pw-state.json"), "utf8"));
  const listener = net.createServer();
  await new Promise<void>(resolve => listener.listen(0, "127.0.0.1", resolve));
  const port = (listener.address() as net.AddressInfo).port;
  await new Promise<void>(resolve => listener.close(() => resolve()));
  const url = `http://127.0.0.1:${port}`;
  const server = spawn(state.serverBin, ["-addr", `127.0.0.1:${port}`, "-base-url", url, ...(settled ? ["-sender-grace", "1s"] : [])], { stdio: "ignore" });
  const exited = new Promise<void>(resolve => { server.once("exit", () => resolve()); server.once("error", () => resolve()); });
  try {
    await expect.poll(async () => (await fetch(`${url}/health`).catch(() => null))?.ok, { timeout: 10_000 }).toBe(true);
    if (settled) await new Promise(resolve => setTimeout(resolve, 1500));
    return await fn(url);
  } finally { server.kill(); await exited; }
}

async function trackSockets(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const w = window as any;
    w.__sockets = [];
    const Native = WebSocket;
    w.WebSocket = class extends Native {
      send(data: string) {
        // Test knob: swallow outgoing frames so no ping reaches the server
        // and no pong ever comes back, as on a silently dead connection.
        if (w.__blackhole) return;
        super.send(data);
      }
      constructor(url: string | URL, protocols?: string | string[]) {
        super(url, protocols);
        w.__sockets.push(this);
        this.addEventListener("message", (event: MessageEvent) => {
          try {
            const env = JSON.parse(event.data);
            if (env.type === "welcome" && env.payload?.resumeToken) w.__resumeToken = env.payload.resumeToken;
          } catch {}
        });
      }
    };
  });
}

async function severSockets(page: Page): Promise<void> {
  await page.evaluate(() => { for (const ws of (window as any).__sockets) ws.close(); });
}

async function goOffline(context: BrowserContext, page: Page): Promise<void> {
  await context.setOffline(true);
  await severSockets(page);
}

async function startSender(page: Page, content: Buffer, name: string): Promise<string> {
  await trackSockets(page);
  await page.goto("/");
  await page.locator(".file-input").setInputFiles({ name, mimeType: "application/octet-stream", buffer: content });
  await expect(page.locator(".share-url")).toBeVisible({ timeout: 10_000 });
  const url = await page.locator(".share-url").textContent();
  return new URL(url!).hash.slice(1);
}

async function expectReceived(receiver: Page, content: Buffer): Promise<void> {
  await expect(receiver.locator(".complete")).toBeVisible({ timeout: 30_000 });
  await verifyDisk(receiver, content.length, createHash("sha256").update(content).digest("hex"));
}

test("sender link survives a dropped socket and the transfer completes", async ({ browser }) => {
  const senderContext = await browser.newContext();
  const receiverContext = await browser.newContext();
  const sender = await senderContext.newPage();
  const receiver = await receiverContext.newPage();
  trackForDiagnostics(receiver, "receiver");
  await receiveToDisk(receiver);
  try {
    const content = Buffer.from("resume me ".repeat(5000));
    const code = await startSender(sender, content, "resume.bin");
    await expect(sender.locator(".share-expiry")).toContainText("Link works until");

    await goOffline(senderContext, sender);
    await expect(sender.locator(".status-text")).toContainText("Reconnecting to the server");
    await senderContext.setOffline(false);
    await expect(sender.locator(".status-text")).toContainText("Waiting for receiver", { timeout: 20_000 });

    await receiver.goto(`/r#${code}`);
    await maybeConfirmBrowserDownload(receiver);
    await expectReceived(receiver, content);
    await expect(sender.locator(".complete")).toBeVisible({ timeout: 30_000 });
  } finally {
    await senderContext.close();
    await receiverContext.close();
  }
});

test("receiver waits while the sender is reconnecting, then transfers", async ({ browser }) => {
  const senderContext = await browser.newContext();
  const receiverContext = await browser.newContext();
  const sender = await senderContext.newPage();
  const receiver = await receiverContext.newPage();
  trackForDiagnostics(receiver, "receiver");
  await receiveToDisk(receiver);
  try {
    const content = Buffer.from("late receiver ".repeat(3000));
    const code = await startSender(sender, content, "late.bin");

    await goOffline(senderContext, sender);
    await expect(sender.locator(".status-text")).toContainText("Reconnecting to the server");

    await receiver.goto(`/r#${code}`);
    await maybeConfirmBrowserDownload(receiver);
    await expect(receiver.locator(".status-text")).toContainText("sender is reconnecting", { timeout: 15_000 });

    await senderContext.setOffline(false);
    await expectReceived(receiver, content);
    await expect(sender.locator(".complete")).toBeVisible({ timeout: 30_000 });
  } finally {
    await senderContext.close();
    await receiverContext.close();
  }
});

test("a completed transfer closes the link", async ({ browser }) => {
  await withSettledServer(async baseURL => {
    const senderContext = await browser.newContext({ baseURL });
    const receiverContext = await browser.newContext({ baseURL });
    const lateContext = await browser.newContext({ baseURL });
    const sender = await senderContext.newPage();
    const receiver = await receiverContext.newPage();
    const late = await lateContext.newPage();
    await receiveToDisk(receiver);
    await receiveToDisk(late);
    try {
      const content = Buffer.from("one shot ".repeat(2000));
      const code = await startSender(sender, content, "done.bin");
      await receiver.goto(`/r#${code}`);
      await maybeConfirmBrowserDownload(receiver);
      await expectReceived(receiver, content);
      await expect(sender.locator(".complete")).toBeVisible({ timeout: 30_000 });

      await late.goto(`/r#${code}`);
      await maybeConfirmBrowserDownload(late);
      const error = late.locator(".error-message");
      await expect(error).toBeVisible({ timeout: 15_000 });
      await expect(error).toContainText(/not found|closed|expired/i);
      await expect(late.locator("body")).not.toContainText(/reconnecting/i);
    } finally {
      await senderContext.close();
      await receiverContext.close();
      await lateContext.close();
    }
  });
});

test("the done close makes the link unresumable", async ({ browser }) => {
  await withSettledServer(async baseURL => {
    const senderContext = await browser.newContext({ baseURL });
    const receiverContext = await browser.newContext({ baseURL });
    const sender = await senderContext.newPage();
    const receiver = await receiverContext.newPage();
    await receiveToDisk(receiver);
    try {
      const content = Buffer.from("one shot ".repeat(2000));
      const code = await startSender(sender, content, "done2.bin");
      await receiver.goto(`/r#${code}`);
      await maybeConfirmBrowserDownload(receiver);
      await expectReceived(receiver, content);
      await expect(sender.locator(".complete")).toBeVisible({ timeout: 30_000 });

      // The done close must have ended the link: resuming is refused as closed.
      const sessionId = code.split("-")[0];
      const resumeError = await sender.evaluate(({ sessionId }) => new Promise<string>((resolve, reject) => {
        const token = (window as any).__resumeToken;
        const ws = new WebSocket(`${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/ws`);
        const timer = setTimeout(() => reject(new Error("no reply to resume")), 10_000);
        ws.onopen = () => ws.send(JSON.stringify({ type: "resume", payload: { version: 2, sessionId, token, clientType: "browser" } }));
        ws.onmessage = event => {
          const env = JSON.parse(event.data);
          clearTimeout(timer);
          resolve(env.type === "error" ? env.payload.code : env.type);
          ws.close();
        };
      }), { sessionId });
      expect(resumeError).toBe("link_closed");
    } finally {
      await senderContext.close();
      await receiverContext.close();
    }
  });
});

test("the resume token never appears in the URL, storage, console, or page text", async ({ browser }) => {
  const context = await browser.newContext();
  const sender = await context.newPage();
  const logs: string[] = [];
  sender.on("console", message => logs.push(message.text()));
  sender.on("pageerror", error => logs.push(error.message));
  try {
    await startSender(sender, Buffer.from("secret"), "token.bin");
    await goOffline(context, sender);
    await expect(sender.locator(".status-text")).toContainText("Reconnecting to the server");
    await context.setOffline(false);
    await expect(sender.locator(".status-text")).toContainText("Waiting for receiver", { timeout: 20_000 });

    const seen = await sender.evaluate(() => {
      const token: string | undefined = (window as any).__resumeToken;
      const dump = (s: Storage) => JSON.stringify(Object.entries(s));
      return {
        token,
        href: location.href,
        local: dump(localStorage),
        session: dump(sessionStorage),
        text: document.documentElement.outerHTML,
      };
    });
    expect(seen.token).toBeTruthy();
    for (const [where, value] of Object.entries({ href: seen.href, local: seen.local, session: seen.session, text: seen.text, console: logs.join("\n") })) {
      expect(value.includes(seen.token!), `token leaked into ${where}`).toBe(false);
    }
  } finally {
    await context.close();
  }
});

test("a silently dead socket is detected and the link resumes", async ({ browser }) => {
  test.setTimeout(120_000);
  const context = await browser.newContext();
  const sender = await context.newPage();
  try {
    await startSender(sender, Buffer.from("watchdog"), "dog.bin");
    await sender.evaluate(() => { (window as any).__blackhole = true; });
    await expect(sender.locator(".status-text")).toContainText("Reconnecting to the server", { timeout: 55_000 });
    // New sockets are black-holed too until the knob is cleared.
    await sender.evaluate(() => { (window as any).__blackhole = false; });
    await expect(sender.locator(".status-text")).toContainText("Waiting for receiver", { timeout: 30_000 });
  } finally {
    await context.close();
  }
});

test("closing the sender tab ends the link", async ({ browser }) => {
  await withSettledServer(async baseURL => {
    const senderContext = await browser.newContext({ baseURL });
    const receiverContext = await browser.newContext({ baseURL });
    const sender = await senderContext.newPage();
    const receiver = await receiverContext.newPage();
    await receiveToDisk(receiver);
    try {
      const code = await startSender(sender, Buffer.from("bye"), "bye.bin");
      await sender.close();
      await new Promise(resolve => setTimeout(resolve, 1000));
      await receiver.goto(`/r#${code}`);
      await maybeConfirmBrowserDownload(receiver);
      const error = receiver.locator(".error-message");
      await expect(error).toBeVisible({ timeout: 15_000 });
      await expect(error).toContainText(/not found|closed|expired/i);
      await expect(receiver.locator("body")).not.toContainText(/reconnecting/i);
    } finally {
      await senderContext.close();
      await receiverContext.close();
    }
  });
});

test("a sender clock 25 hours fast does not expire the link", async ({ browser }) => {
  const senderContext = await browser.newContext();
  const receiverContext = await browser.newContext();
  const sender = await senderContext.newPage();
  const receiver = await receiverContext.newPage();
  await receiveToDisk(receiver);
  await sender.addInitScript(() => {
    const native = Date.now.bind(Date);
    Date.now = () => native() + 25 * 3600 * 1000;
  });
  try {
    const content = Buffer.from("skewed ".repeat(1000));
    const code = await startSender(sender, content, "skew.bin");
    await expect(sender.locator(".share-expiry")).toContainText("Link works until");
    await receiver.goto(`/r#${code}`);
    await maybeConfirmBrowserDownload(receiver);
    await expectReceived(receiver, content);
    await expect(sender.locator(".complete")).toBeVisible({ timeout: 30_000 });
    await expect(sender.locator(".error-message")).toHaveCount(0);
  } finally {
    await senderContext.close();
    await receiverContext.close();
  }
});

test("a wrong code stops waiting after the not-found cap on a freshly started server", async ({ browser }) => {
  test.setTimeout(150_000);
  await withSettledServer(async baseURL => {
    const context = await browser.newContext({ baseURL });
    const receiver = await context.newPage();
    await receiveToDisk(receiver);
    try {
      // A well-formed code minted on the shared server, unknown to this fresh
      // one, which therefore adds retryAfterMs to session_not_found.
      const minter = await browser.newPage();
      const code = await startSender(minter, Buffer.from("x"), "x.bin");
      await minter.close();
      await receiver.goto(`/r#${code}`);
      await maybeConfirmBrowserDownload(receiver);
      await expect(receiver.locator(".status-text")).toContainText("Looking for the sender", { timeout: 20_000 });
      await expect(receiver.locator("body")).not.toContainText(/sender is reconnecting/i);
      // The 90 s cap (NOT_FOUND_RETRY_LIMIT_MS) ends the wait with the normal error.
      const error = receiver.locator(".error-message");
      await expect(error).toBeVisible({ timeout: 110_000 });
      await expect(error).toContainText(/not found/i);
    } finally {
      await context.close();
    }
  }, { settled: false });
});

test("an unreachable server shows a neutral message, then the receiver recovers", async ({ browser }) => {
  const senderContext = await browser.newContext();
  const receiverContext = await browser.newContext();
  const sender = await senderContext.newPage();
  const receiver = await receiverContext.newPage();
  await receiveToDisk(receiver);
  try {
    const content = Buffer.from("offline receiver ".repeat(1000));
    const code = await startSender(sender, content, "net.bin");
    await receiver.goto(`/r#${code}`);
    await expect(receiver.locator(".confirm-btn")).toBeVisible();
    await receiverContext.setOffline(true);
    await receiver.locator(".confirm-btn").click();
    await expect(receiver.locator(".status-text")).toContainText("Can't reach the server", { timeout: 10_000 });
    await expect(receiver.locator("body")).not.toContainText(/sender is reconnecting/i);
    await receiverContext.setOffline(false);
    await expectReceived(receiver, content);
    await expect(sender.locator(".complete")).toBeVisible({ timeout: 30_000 });
  } finally {
    await senderContext.close();
    await receiverContext.close();
  }
});

test("a receiver that leaves during sender key derivation is noticed promptly", async ({ browser }) => {
  const senderContext = await browser.newContext();
  const receiverContext = await browser.newContext();
  const sender = await senderContext.newPage();
  const receiver = await receiverContext.newPage();
  await receiveToDisk(receiver);
  await sender.addInitScript(() => {
    // Slow every key import on the sender so the receiver can leave while the
    // sender is mid-derivation, with nothing listening for peer-left.
    const native = crypto.subtle.importKey.bind(crypto.subtle);
    (crypto.subtle as any).importKey = async (...args: any[]) => {
      if ((window as any).__slowKeys) await new Promise(resolve => setTimeout(resolve, 1500));
      return (native as any)(...args);
    };
  });
  try {
    const code = await startSender(sender, Buffer.from("leaver"), "leave.bin");
    await sender.evaluate(() => { (window as any).__slowKeys = true; });
    await receiver.goto(`/r#${code}`);
    await maybeConfirmBrowserDownload(receiver);
    await expect(sender.locator(".status-text")).toContainText("Exchanging encryption keys", { timeout: 10_000 });
    await new Promise(resolve => setTimeout(resolve, 700));
    await receiver.close();
    // A resumable link re-arms instead of failing (see rearm.spec.ts).
    await expect(sender.locator(".status-text")).toContainText("receiver disconnected before the transfer started", { timeout: 12_000 });
    await expect(sender.locator(".error-message")).toHaveCount(0);
  } finally {
    await senderContext.close();
    await receiverContext.close();
  }
});
