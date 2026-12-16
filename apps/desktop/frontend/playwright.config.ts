// SPDX-License-Identifier: MIT

import { defineConfig } from "@playwright/test";

export const PORT = 18091;

export default defineConfig({
  testDir: "./tests",
  outputDir: "test-results/pw",
  timeout: 60_000,
  retries: 0,
  workers: 1,
  fullyParallel: false,
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    headless: true,
    // The screenshots are the artifact; no traces, videos or extra captures.
    trace: "off",
    screenshot: "off",
    video: "off",
  },
  projects: [{ name: "chromium", use: { browserName: "chromium" } }],
  webServer: {
    command: "node tests/serve.mjs",
    url: `http://127.0.0.1:${PORT}/index.html`,
    reuseExistingServer: false,
    timeout: 15_000,
  },
});
