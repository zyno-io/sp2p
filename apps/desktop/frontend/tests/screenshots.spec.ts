// SPDX-License-Identifier: MIT

import { expect, test } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

const STATES = [
  "01-idle",
  "02-send-waiting",
  "03-send-connecting-verify",
  "04-send-transferring",
  "05-send-done",
  "06-receive-loading",
  "07-receive-preview",
  "08-receive-preview-warnings",
  "09-receive-unavailable",
  "10-approval-needed",
  "11-relay-prompt",
  "12-receive-transferring",
  "13-receive-done",
  "14-error-wrong-code",
  "15-error-link-expired",
  "16-receive-transferring-relayed",
  "17-update-available",
  "18-update-ready",
  "19-update-ready-busy",
  "20-update-failed",
  "21-receive-connecting",
  "22-send-verifying",
  "23-error-connection",
];
const THEMES = ["light", "dark"] as const;

// Playwright wipes test-results at the start of a run, so the PNGs and the
// manifest are written through fs after the run has started.
const outRoot = path.resolve("test-results", "screenshots");

interface Entry {
  state: string;
  theme: string;
  file: string;
  ok: boolean;
}
const manifest: Entry[] = [];

test.describe.configure({ mode: "serial" });

test.use({
  viewport: { width: 880, height: 640 },
  deviceScaleFactor: 2,
  reducedMotion: "reduce",
});

test.beforeAll(() => {
  fs.rmSync(outRoot, { recursive: true, force: true });
  for (const theme of THEMES) fs.mkdirSync(path.join(outRoot, theme), { recursive: true });
});

test.afterAll(() => {
  fs.mkdirSync(outRoot, { recursive: true });
  fs.writeFileSync(path.join(outRoot, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
});

for (const theme of THEMES) {
  for (const state of STATES) {
    test(`${state} (${theme})`, async ({ page }) => {
      const file = path.join(theme, `${state}.png`);
      const entry: Entry = { state, theme, file, ok: false };
      manifest.push(entry);

      await page.clock.install({ time: new Date("2026-12-16T12:00:00Z") });
      await page.emulateMedia({ colorScheme: theme, reducedMotion: "reduce" });
      await page.goto(`/index.html?state=${state}`);
      await page.waitForSelector("html[data-ready='1']");
      await page.evaluate(() => document.fonts.ready);
      await expect(page.locator("#footer-info")).not.toBeEmpty();

      await page.screenshot({
        path: path.join(outRoot, file),
        fullPage: true,
        animations: "disabled",
        caret: "hide",
      });
      entry.ok = true;
    });
  }
}
