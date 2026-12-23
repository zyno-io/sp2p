import { spawn } from "child_process";
import { mkdtempSync, readFileSync, rmSync, truncateSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { createHash } from "node:crypto";
import { test, expect } from "./fixtures";
import { flushDiagnostics, trackCLIForDiagnostics, trackForDiagnostics, watchCLI } from "./helpers";

test.afterEach(async ({}, testInfo) => { await flushDiagnostics(testInfo); });

async function extractCodeFromShareUrl(page: { locator: (selector: string) => any }): Promise<string> {
  const shareUrl = page.locator(".share-url");
  await expect(shareUrl).toBeVisible({ timeout: 10_000 });
  const text = await shareUrl.textContent();
  expect(text).toBeTruthy();
  return new URL(text!).hash.slice(1);
}

async function maybeConfirmBrowserDownload(page: { locator: (selector: string) => any }): Promise<void> {
  const confirmButton = page.locator(".confirm-btn");
  try {
    await confirmButton.click({ timeout: 5_000 });
  } catch {
    // Some flows may not show the confirmation card if file-info is unavailable.
  }
}

// ── Browser → Browser ───────────────────────────────────────────────────────

test("sender hides the share section before WebRTC negotiation finishes", async ({ browser }) => {
  const sender = await browser.newPage();
  const receiver = await browser.newPage();
  // Hold offer creation after the receiver joins, proving removal does not
  // depend on the data channel opening or payload transmission beginning.
  await sender.addInitScript(() => {
    RTCPeerConnection.prototype.createOffer = () => new Promise(() => {});
  });
  await receiver.addInitScript(() => { delete (window as any).showSaveFilePicker; });
  try {
    await sender.goto("/");
    await sender.locator(".file-input").setInputFiles({ name: "join.txt", mimeType: "text/plain", buffer: Buffer.from("one use") });
    const code = await extractCodeFromShareUrl(sender);
    await sender.locator(".qr-btn").click();
    await expect(sender.locator(".qr-overlay")).toBeVisible();
    await receiver.goto(`/r#${code}`);
    await receiver.locator(".confirm-btn").click();
    await expect(sender.locator(".step-p2p")).toContainText("Creating connection offer");
    await expect(sender.locator(".share-display")).toBeHidden();
    await expect(sender.locator(".qr-overlay")).toHaveCount(0);
    await expect(sender.locator(".step-transfer")).not.toHaveClass(/step-active/);
  } finally {
    await sender.close();
    await receiver.close();
  }
});

test("browser sender → browser receiver transfers a file", async ({
  browser,
}) => {
  const senderContext = await browser.newContext();
  const senderPage = await senderContext.newPage();
  const receiverContext = await browser.newContext();
  const receiverPage = await receiverContext.newPage();
  trackForDiagnostics(receiverPage, "receiver");
  if (process.env.SP2P_TEST_WEBRTC_DEBUG === "1") {
    for (const [role, page] of [["sender", senderPage], ["receiver", receiverPage]] as const) {
      page.on("console", message => {
        if (message.text().includes("WebRTC:")) console.log(`${role}: ${message.text()}`);
      });
    }
  }
  await receiverPage.addInitScript(() => { delete (window as any).showSaveFilePicker; });

  try {
    // Exercise a full protocol chunk, which may exceed the DataChannel's
    // negotiated message limit after encryption and framing.
    const fileContent = Buffer.alloc(256 * 1024, "B");

    // Sender: open send page and select file.
    await senderPage.goto("/");
    await senderPage.locator(".file-input").setInputFiles({
      name: "b2b-test.txt",
      mimeType: "text/plain",
      buffer: Buffer.from(fileContent),
    });

    // Wait for transfer link to appear and extract the code.
    const code = await extractCodeFromShareUrl(senderPage);
    expect(code).toBeTruthy();

    // Receiver: open receive page with the code.
    await receiverPage.goto(`/r#${code}`);
    await maybeConfirmBrowserDownload(receiverPage);

    // Wait for transfer to complete on both sides.
    await expect(senderPage.locator(".complete")).toBeVisible({
      timeout: 30_000,
    });
    await expect(senderPage.locator(".complete-title")).toContainText("Sent");
    await expect(senderPage.locator(".complete-name")).toContainText("b2b-test.txt");

    await expect(receiverPage.locator(".complete")).toBeVisible({
      timeout: 30_000,
    });
    await expect(receiverPage.locator(".complete-title")).toContainText("Received");
    await expect(receiverPage.locator(".complete-name")).toContainText("b2b-test.txt");

    // Verify step indicators show done.
    await expect(senderPage.locator(".step-p2p")).toContainText(
      "P2P connected via WebRTC"
    );
    await expect(receiverPage.locator(".step-p2p")).toContainText(
      "P2P connected via WebRTC"
    );
  } finally {
    await senderContext.close();
    await receiverContext.close();
  }
});

// ── CLI → Browser ───────────────────────────────────────────────────────────

test("active browser transfer removes commands and reports sending and connection stages", async ({ browser }) => {
  const sender = await browser.newPage();
  const receiver = await browser.newPage();
  trackForDiagnostics(receiver, "receiver");
  const stages: string[] = [];
  sender.on("console", message => { if (message.text().includes("WebRTC:")) stages.push(message.text()); });
  await receiver.addInitScript(() => {
    const chunks: Uint8Array[] = [];
    (window as any).showSaveFilePicker = async () => ({
      createWritable: async () => ({
        write: async (chunk: Uint8Array) => {
          if (!chunks.length) await new Promise<void>(resolve => { (window as any).__releaseSink = resolve; });
          chunks.push(chunk.slice());
        },
        close: async () => {
          const blob = new Blob(chunks);
          const bytes = await blob.arrayBuffer();
          const hash = await crypto.subtle.digest("SHA-256", bytes);
          (window as any).__receivedHash = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
        },
        abort: async () => {},
      }),
    });
    (window as any).__p2pStages = [];
    new MutationObserver(() => {
      const text = document.querySelector(".step-p2p")?.textContent;
      if (text) (window as any).__p2pStages.push(text);
    }).observe(document, { subtree: true, childList: true, characterData: true });
  });
  try {
    const content = Buffer.alloc(6 * 1024 * 1024, "W");
    await sender.goto("/");
    await sender.locator(".file-input").setInputFiles({ name: "window.bin", mimeType: "application/octet-stream", buffer: content });
    const code = await extractCodeFromShareUrl(sender);
    await receiver.goto(`/r#${code}`);
    await receiver.locator(".confirm-btn").click();
    await receiver.waitForFunction(() => typeof (window as any).__releaseSink === "function");
    await expect(sender.locator(".status-text")).toHaveText("Sending file...");
    await expect(sender.locator(".share-display")).toBeHidden();
    await expect(receiver.locator(".confirm-transfer, .confirm-cli, .confirm-curl, .confirm-wget, .confirm-powershell")).toHaveCount(0);
    const observed: string[] = await receiver.evaluate(() => (window as any).__p2pStages);
    expect(observed.some(stage => stage.includes("Establishing P2P connection —"))).toBe(true);
    expect(stages.some(stage => stage.includes("Waiting for receiver's answer"))).toBe(true);
    // Let the receiver continue while the sender's page has focus.
    await sender.bringToFront();
    await receiver.evaluate(() => (window as any).__releaseSink());
    await expect(receiver.locator(".complete")).toBeVisible();
    await expect(sender.locator(".complete")).toBeVisible();
    const hash = await receiver.evaluate(() => (window as any).__receivedHash);
    expect(hash).toBe(createHash("sha256").update(content).digest("hex"));
  } finally {
    await sender.close();
    await receiver.close();
  }
});

test("CLI sender → browser receiver transfers a file", async ({
  page,
  cliBin,
  wsUrl,
}) => {
  trackForDiagnostics(page, "receiver");
  const tmpDir = mkdtempSync(join(tmpdir(), "sp2p-pw-cli-"));
  const srcFile = join(tmpDir, "cli-to-browser.txt");
  const fileContent = "CLI to browser test — " + Date.now();
  writeFileSync(srcFile, fileContent);

  // Start CLI sender.
  const sender = spawn(cliBin, ["send", srcFile], {
    env: {
      ...process.env,
      SP2P_SERVER: wsUrl,
      SP2P_URL: "http://localhost:18090",
    },
  });

  // Extract code from sender's stderr. stderrChunks is a live array — passed
  // to trackCLIForDiagnostics below so a later dump-on-failure sees every
  // chunk received up to that point, not just what arrived before the code.
  const stderrChunks: string[] = [];
  const code = await new Promise<string>((resolve, reject) => {
    const codeRe = /sp2p receive ([A-Za-z0-9.-]+)\r?\n/;
    let output = "";
    const timer = setTimeout(() => {
      sender.kill();
      reject(new Error("Timeout waiting for code."));
    }, 15_000);

    sender.stderr?.on("data", (chunk: Buffer) => {
      const text = chunk.toString();
      stderrChunks.push(text);
      output += text;
      const match = codeRe.exec(output);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    });

    sender.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
  trackCLIForDiagnostics({
    code: Promise.resolve(code), stderr: stderrChunks, eventLog: [],
    exited: new Promise(resolve => sender.once("exit", resolve)), counts: [], transports: [],
  }, "sender");

  try {
    // Browser receiver: navigate to receive page with the code.
    // Set up download listener before navigating.
    await page.addInitScript(() => { delete (window as any).showSaveFilePicker; });
    const downloadPromise = page.waitForEvent("download", { timeout: 30_000 });
    await page.goto(`/r#${code}`);
    await maybeConfirmBrowserDownload(page);

    // Wait for transfer to complete.
    await expect(page.locator(".complete")).toBeVisible({ timeout: 30_000 });
    await expect(page.locator(".complete-title")).toContainText("Received");
    await expect(page.locator(".complete-name")).toContainText("cli-to-browser.txt");

    // Verify the download was triggered.
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toBe("cli-to-browser.txt");

    // Read download content and verify.
    const downloadPath = await download.path();
    if (downloadPath) {
      const downloadedContent = readFileSync(downloadPath, "utf-8");
      expect(downloadedContent).toBe(fileContent);
    }
  } finally {
    sender.kill();
  }
});

// A CLI sender's offer can arrive before the browser receiver has finished
// deriving session keys and started listening for it. Slowing key derivation
// forces that ordering; the offer must still be answered.
test("CLI sender offer that arrives before the browser listens is still answered", async ({
  page,
  cliBin,
  wsUrl,
}) => {
  trackForDiagnostics(page, "receiver");
  const tmpDir = mkdtempSync(join(tmpdir(), "sp2p-pw-cli-"));
  const srcFile = join(tmpDir, "early-offer.txt");
  const fileContent = "early offer — " + Date.now();
  writeFileSync(srcFile, fileContent);

  const sender = spawn(cliBin, ["send", "-transport", "webrtc", srcFile], {
    env: { ...process.env, SP2P_SERVER: wsUrl, SP2P_URL: "http://127.0.0.1:18090" },
  });
  const stderrChunks: string[] = [];
  const code = await new Promise<string>((resolve, reject) => {
    const codeRe = /sp2p receive ([A-Za-z0-9.-]+)\r?\n/;
    let output = "";
    const timer = setTimeout(() => { sender.kill(); reject(new Error("Timeout waiting for code.")); }, 15_000);
    sender.stderr?.on("data", (chunk: Buffer) => {
      const text = chunk.toString();
      stderrChunks.push(text);
      output += text;
      const match = codeRe.exec(output);
      if (match) { clearTimeout(timer); resolve(match[1]); }
    });
    sender.on("error", (err) => { clearTimeout(timer); reject(err); });
  });
  trackCLIForDiagnostics({
    code: Promise.resolve(code), stderr: stderrChunks, eventLog: [],
    exited: new Promise(resolve => sender.once("exit", resolve)), counts: [], transports: [],
  }, "sender");

  try {
    await page.addInitScript(() => {
      delete (window as any).showSaveFilePicker;
      // Hold the receiver's X25519 key agreement (the step before it starts
      // listening for an offer) until the CLI's offer has reached the page.
      let offerSeen!: () => void;
      const offerArrived = new Promise<void>(resolve => { offerSeen = resolve; });
      const NativeWebSocket = window.WebSocket;
      window.WebSocket = class extends NativeWebSocket {
        constructor(...args: ConstructorParameters<typeof WebSocket>) {
          super(...args);
          this.addEventListener("message", event => {
            // Release on a later task, after the app's own handler has seen
            // this frame; microtasks between listeners would let Chromium
            // finish key agreement before the app processes the offer.
            if (typeof event.data === "string" && event.data.includes('"type":"offer"')) setTimeout(offerSeen, 50);
          });
        }
      } as typeof WebSocket;
      const derive = crypto.subtle.deriveBits.bind(crypto.subtle);
      crypto.subtle.deriveBits = (async (...args: Parameters<SubtleCrypto["deriveBits"]>) => {
        const algorithm = args[0] as { name?: string };
        if (algorithm?.name === "X25519") {
          await Promise.race([offerArrived, new Promise(resolve => setTimeout(resolve, 10_000))]);
        }
        return derive(...args);
      }) as SubtleCrypto["deriveBits"];
    });
    const downloadPromise = page.waitForEvent("download", { timeout: 60_000 });
    await page.goto(`/r#${code}`);
    await maybeConfirmBrowserDownload(page);
    await expect(page.locator(".complete")).toBeVisible({ timeout: 60_000 });
    const download = await downloadPromise;
    const downloadPath = await download.path();
    expect(downloadPath).toBeTruthy();
    expect(readFileSync(downloadPath!, "utf-8")).toBe(fileContent);
  } finally {
    sender.kill();
  }
});

// ── Browser → CLI ───────────────────────────────────────────────────────────

test("browser sender → CLI receiver transfers a file", async ({
  page,
  cliBin,
  wsUrl,
}) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "sp2p-pw-cli-"));
  // This spans multiple responsive browser send chunks and verifies that the
  // CLI accepts the complete encrypted transfer.
  const fileContent = Buffer.alloc(256 * 1024, "B");

  // Browser sender: open send page and select file.
  await page.goto("/");
  await page.locator(".file-input").setInputFiles({
    name: "browser-to-cli.txt",
    mimeType: "text/plain",
    buffer: Buffer.from(fileContent),
  });

  // Wait for transfer link and extract the code.
  const code = await extractCodeFromShareUrl(page);
  expect(code).toBeTruthy();

  // Start CLI receiver.
  const receiver = spawn(cliBin, ["receive", "-output", tmpDir, code], {
    env: { ...process.env, SP2P_SERVER: wsUrl },
  });

  let receiverStderr = "";
  receiver.stderr?.on("data", (chunk: Buffer) => {
    receiverStderr += chunk.toString();
  });

  // Set up exit promise early so we don't miss the event.
  const exitPromise = new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => {
      receiver.kill();
      reject(
        new Error(
          `CLI receiver timed out.\nstderr: ${receiverStderr}`
        )
      );
    }, 30_000);
    receiver.on("exit", (code) => {
      clearTimeout(timer);
      resolve(code ?? 1);
    });
  });

  try {
    // Wait for transfer to complete on the browser side.
    await expect(page.locator(".complete")).toBeVisible({ timeout: 30_000 });
    await expect(page.locator(".complete-title")).toContainText("Sent");
    await expect(page.locator(".complete-name")).toContainText("browser-to-cli.txt");

    // Wait for CLI receiver to exit.
    const exitCode = await exitPromise;
    expect(exitCode).toBe(0);

    // Verify received file.
    const received = readFileSync(join(tmpDir, "browser-to-cli.txt"));
    expect(received.equals(fileContent)).toBe(true);
  } finally {
    receiver.kill();
  }
});

// ── Cancelling ──────────────────────────────────────────────────────────────

for (const cliRole of ["sender", "receiver"] as const) {
  test(`browser says so when the CLI ${cliRole} cancels`, async ({ page, cliBin, wsUrl }) => {
    test.skip(process.platform === "win32", "Windows cannot send the CLI an interrupt");
    trackForDiagnostics(page, "browser");
    const tmpDir = mkdtempSync(join(tmpdir(), "sp2p-pw-cancel-"));
    const env = { ...process.env, SP2P_SERVER: wsUrl, SP2P_URL: "http://localhost:18090" };
    await page.addInitScript(() => { delete (window as any).showSaveFilePicker; });
    let cli: ReturnType<typeof spawn> | undefined;
    try {
      if (cliRole === "sender") {
        // Standard input that never ends, so the transfer cannot finish first.
        cli = spawn(cliBin, ["send", "-format", "json", "-"], { env });
        cli.stdin?.on("error", () => {});
        cli.stdin?.write(Buffer.alloc(1 << 20));
        const watch = watchCLI(cli);
        trackCLIForDiagnostics(watch, "sender");
        await page.goto(`/r#${await watch.code}`);
        await maybeConfirmBrowserDownload(page);
      } else {
        const file = join(tmpDir, "big.bin");
        writeFileSync(file, "");
        truncateSync(file, 4 * 1024 ** 3); // sparse; far more than is sent before the cancel
        await page.goto("/");
        await page.locator(".file-input").setInputFiles(file);
        const code = await extractCodeFromShareUrl(page);
        cli = spawn(cliBin, ["receive", "-format", "json", "-output", tmpDir, code], { env });
        trackCLIForDiagnostics(watchCLI(cli), "receiver");
      }
      await expect(page.locator(".step-transfer")).toHaveClass(/step-active/, { timeout: 30_000 });
      cli.kill("SIGINT");
      await expect(page.locator(".error-message")).toHaveText("The other side cancelled the transfer.");
    } finally {
      cli?.kill("SIGKILL");
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
}
