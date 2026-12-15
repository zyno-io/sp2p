// SPDX-License-Identifier: MIT

import { createHash } from "node:crypto";
import type { BrowserContext, Page } from "@playwright/test";
import { test, expect } from "./fixtures";
import { flushDiagnostics, maybeConfirmBrowserDownload, receiveToDisk, trackForDiagnostics, verifyDisk } from "./helpers";

test.afterEach(async ({}, testInfo) => { await flushDiagnostics(testInfo); });

// Test-only hook: remember every WebSocket and the resume token the server
// issues, so a test can sever sockets and check the token never leaks. The
// production bundle exposes nothing like this.
async function trackSockets(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const w = window as any;
    w.__sockets = [];
    const Native = WebSocket;
    w.WebSocket = class extends Native {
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
  const senderContext = await browser.newContext();
  const receiverContext = await browser.newContext();
  const lateContext = await browser.newContext();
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
