// SPDX-License-Identifier: MIT

import { test, expect } from "./fixtures";
import type { Page } from "@playwright/test";

// A syntactically valid code for a session that does not exist: the receive
// page still shows its confirmation card (without a preview).
const CODE = "abc23xyz-3kTMd92mB1x0Qw7RZeYh5A";

const UA = {
  iphone: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
  android: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36",
  mac: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
  windows: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
  linux: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
};

async function openReceive(page: Page, ua: string, opts: { storeConfig?: boolean; desktopRelease?: boolean; raw?: boolean } = {}): Promise<void> {
  await page.addInitScript((u) => {
    Object.defineProperty(navigator, "userAgent", { get: () => u });
    Object.defineProperty(navigator, "userAgentData", { get: () => undefined });
  }, ua);
  if (opts.storeConfig || opts.desktopRelease || opts.raw) {
    // Emulate a server configured with store IDs (the test server has none).
    await page.route("**/r", async (route) => {
      const resp = await route.fetch();
      let body = await resp.text();
      if (opts.storeConfig) {
        body = body
          .replace('data-apple-app-store-id=""', 'data-apple-app-store-id="1234567890"')
          .replace('data-android-package=""', 'data-android-package="io.zyno.sp2p"');
      }
      if (opts.desktopRelease) {
        body = body
          .replace('data-desktop-asset-darwin=""', 'data-desktop-asset-darwin="sp2p-desktop_darwin_universal.dmg"')
          .replace('data-desktop-asset-windows=""', 'data-desktop-asset-windows="sp2p-desktop_windows_amd64.exe"');
      }
      if (opts.raw) {
        // A raw static file: placeholders were never replaced.
        body = body
          .replace('data-apple-app-store-id=""', 'data-apple-app-store-id="{{SP2P_APPLE_APP_STORE_ID}}"')
          .replace('data-android-package=""', 'data-android-package="{{SP2P_ANDROID_PACKAGE}}"');
      }
      await route.fulfill({ response: resp, body });
    });
  }
  await page.goto(`/r#${CODE}`);
  await expect(page.locator(".confirm-transfer")).toBeVisible({ timeout: 15_000 });
}

test.describe("Open in app (receive page)", () => {
  test("iOS: sp2p:// link built from the code, fragment cleared", async ({ page }) => {
    await openReceive(page, UA.iphone, { storeConfig: true });
    const link = page.locator(".app-open-link");
    await expect(link).toBeVisible();
    const host = new URL(page.url()).host;
    await expect(link).toHaveAttribute("href", `sp2p://${host}/r#${CODE}`);
    // The fragment is still cleared from the address bar.
    expect(new URL(page.url()).hash).toBe("");
    expect(page.url()).not.toContain(CODE);
    // Browser receive stays the primary action.
    await expect(page.locator(".confirm-btn")).toBeVisible();
  });

  test("iOS: nothing about apps without an App Store listing", async ({ page }) => {
    await openReceive(page, UA.iphone);
    await expect(page.locator(".app-open")).toBeHidden();
  });

  test("iOS: App Store badge appears when configured", async ({ page }) => {
    await openReceive(page, UA.iphone, { storeConfig: true });
    await expect(page.locator(".store-badge-apple")).toHaveAttribute("href", "https://apps.apple.com/app/id1234567890");
    await expect(page.locator(".store-badge-play")).toBeHidden();
  });

  test("Android: intent:// link with query code and code-free fallback", async ({ page }) => {
    await openReceive(page, UA.android, { storeConfig: true });
    const host = new URL(page.url()).host;
    const href = (await page.locator(".app-open-link").getAttribute("href"))!;
    expect(href.startsWith(`intent://${host}/r?c=${CODE}#Intent;scheme=sp2p;package=io.zyno.sp2p;`)).toBe(true);
    expect(href.endsWith(";end")).toBe(true);
    const fallback = decodeURIComponent(href.match(/S\.browser_fallback_url=([^;]+);/)![1]);
    expect(fallback).toBe("https://play.google.com/store/apps/details?id=io.zyno.sp2p");
    expect(fallback).not.toContain(CODE);
    expect(page.url()).not.toContain(CODE);
    await expect(page.locator(".store-badge-play")).toBeVisible();
  });

  test("desktop: nothing about apps without a published release", async ({ page }) => {
    await openReceive(page, UA.mac);
    await expect(page.locator(".app-open")).toBeHidden();
  });

  test("Android: nothing about apps without a Play listing", async ({ page }) => {
    await openReceive(page, UA.android);
    await expect(page.locator(".app-open")).toBeHidden();
  });

  test("raw placeholders are treated as unset", async ({ page }) => {
    await openReceive(page, UA.android, { raw: true });
    await expect(page.locator(".app-open")).toBeHidden();
    const href = (await page.locator(".app-open-link").getAttribute("href"))!;
    expect(href).not.toContain("{{");
  });

  test("macOS: desktop link and download link", async ({ page }) => {
    await openReceive(page, UA.mac, { desktopRelease: true });
    const host = new URL(page.url()).host;
    await expect(page.locator(".app-open-link")).toHaveAttribute("href", `sp2p://${host}/r#${CODE}`);
    await expect(page.locator(".store-badge-desktop")).toHaveAttribute("href", "/dl/sp2p-desktop_darwin_universal.dmg");
  });

  test("Windows: desktop link", async ({ page }) => {
    await openReceive(page, UA.windows, { desktopRelease: true });
    const host = new URL(page.url()).host;
    await expect(page.locator(".app-open-link")).toHaveAttribute("href", `sp2p://${host}/r#${CODE}`);
    await expect(page.locator(".store-badge-desktop")).toHaveAttribute("href", "/dl/sp2p-desktop_windows_amd64.exe");
  });

  test("Linux: hidden", async ({ page }) => {
    await openReceive(page, UA.linux);
    await expect(page.locator(".app-open")).toBeHidden();
  });

  test("server-rendered /r never contains the code", async ({ request }) => {
    const resp = await request.get(`/r?c=${CODE}`, { headers: { Accept: "text/html" } });
    const html = await resp.text();
    expect(html).not.toContain(CODE);
    expect(html).not.toContain("sp2p://");
  });
});
