// SPDX-License-Identifier: MIT

import { expect, test } from "@playwright/test";

// Progress events must not replace the running card: that would restart its
// animations and lose a click on Cancel that spans an update.
test("progress updates the running card in place", async ({ page }) => {
  await page.goto("/index.html?state=12-receive-transferring");
  await page.waitForSelector("html[data-ready='1']");
  const cancel = await page.getByRole("button", { name: "Cancel" }).elementHandle();
  await expect(page.locator(".progress-pct")).toHaveText("41%");

  const emit = (over: object) =>
    page.evaluate((o) => {
      const w = window as unknown as { emitState(ev: object): void; rev?: number };
      w.rev = (w.rev ?? 100) + 1;
      const base = {
        id: "transfer-1", seq: 2, kind: "receive", status: "transferring", step: "data",
        name: "design-assets", size: 1000, fileCount: 48, isFolder: true, peerType: "app",
        verifyCode: "5be20d94", method: "tcp", done: 0, total: 1000, speedBps: 10,
      };
      w.emitState({ rev: w.rev, link: null, removed: "", transfer: { ...base, rev: w.rev, ...o } });
    }, over);

  await emit({ done: 750, speedBps: 0 }); // speed and time left disappear
  await expect(page.locator(".progress-pct")).toHaveText("75%");
  await expect(page.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "75");
  await emit({ done: 1000 });
  await expect(page.locator(".step-active .step-title")).toHaveText("Verifying and saving");
  expect(await cancel?.evaluate((n) => n.isConnected)).toBe(true);

  await emit({ status: "done", done: 1000, durationMs: 2000, savedPath: "/tmp/x" });
  await expect(page.locator(".summary")).toContainText("Direct · TCP");
  expect(await cancel?.evaluate((n) => n.isConnected)).toBe(false);
});
