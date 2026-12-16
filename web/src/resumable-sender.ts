// SPDX-License-Identifier: MIT

// A sender signaling session that survives socket drops while it waits for a
// receiver. The server issues a resume token in Welcome; after a drop the
// sender reconnects with `resume` and keeps the same session ID. Against a
// server that issues no token, this behaves like a plain SignalClient wait.

import { log } from "./log";
import { PROTOCOL_VERSION, SignalClient, type Envelope } from "./signal";

export type ReconnectState = "reconnecting" | "reconnected";

const PING_INTERVAL_MS = 25_000;
const PONG_TIMEOUT_MS = 15_000;
const PROBE_TIMEOUT_MS = 8_000;
const CONNECT_TIMEOUT_MS = 10_000;
const WELCOME_TIMEOUT_MS = 15_000;
const BACKOFF_START_MS = 500;
const BACKOFF_MAX_MS = 15_000;
// Without a resume token the server holds a live sender for up to an hour.
const LEGACY_WAIT_MS = 61 * 60 * 1000;
const MAX_TIMER_MS = 2 ** 31 - 1;

// Server `error` envelope surfaced as an exception, keeping the code.
export class SignalError extends Error {
  constructor(message: string, readonly code?: string, readonly retryAfterMs?: number) {
    super(message);
  }
}

const RETRYABLE_CODES = new Set(["rate_limited", "server_busy", "session_busy"]);

function terminalMessage(err: SignalError): string {
  switch (err.code) {
    case "link_expired": return "This link has expired.";
    case "link_closed": return "This link was closed.";
    default: return err.message;
  }
}

// Wait for welcome or an error envelope; handlers are always removed.
function waitForWelcome(client: SignalClient, timeoutMs: number): Promise<Envelope> {
  if (client.closed) return Promise.reject(new Error("Connection closed while waiting for welcome"));
  return new Promise((resolve, reject) => {
    let settled = false;
    const cleanup = () => {
      settled = true;
      clearTimeout(timer);
      client.removeHandler("welcome", onWelcome);
      client.removeHandler("error", onError);
      client.removeHandler("_closed", onClose);
      client.removeHandler("_error", onClose);
    };
    const onWelcome = (env: Envelope) => { if (!settled) { cleanup(); resolve(env); } };
    const onError = (env: Envelope) => {
      if (settled) return;
      cleanup();
      const p = env.payload || {};
      reject(new SignalError(p.message || p.code || "Server error", p.code, p.retryAfterMs));
    };
    const onClose = () => { if (!settled) { cleanup(); reject(new Error("Connection closed while waiting for welcome")); } };
    const timer = setTimeout(() => { if (!settled) { cleanup(); reject(new Error("Timeout waiting for welcome")); } }, timeoutMs);
    client.on("welcome", onWelcome);
    client.on("error", onError);
    client.on("_closed", onClose);
    client.on("_error", onClose);
  });
}

// SignalClient.connect with a bound; a socket that connects late is closed.
function connectWithTimeout(wsUrl: string, timeoutMs: number): Promise<SignalClient> {
  return new Promise((resolve, reject) => {
    let done = false;
    const timer = setTimeout(() => {
      done = true;
      reject(new Error("Cannot connect to signaling server"));
    }, timeoutMs);
    SignalClient.connect(wsUrl).then(
      client => {
        if (done) { client.close(); return; }
        done = true;
        clearTimeout(timer);
        resolve(client);
      },
      err => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

export class ResumableSender {
  private _client: SignalClient;
  private token: string | undefined;
  private features: string[];
  private linkExpiresAtMs = 0; // server clock
  private offsetMs = 0; // server clock minus local clock
  private fileInfo: unknown;
  private disposed = false;

  // Per-wait state.
  private waiting = false;
  private reconnecting = false;
  private onState: ((s: ReconnectState) => void) | undefined;
  private resolveWait: ((v: { client: SignalClient; envelope: Envelope }) => void) | undefined;
  private rejectWait: ((e: Error) => void) | undefined;
  // Re-arm state: the link is waiting again but waitForPeer has not been
  // called yet. A peer that joins in that gap, or a terminal error, is kept
  // for the next waitForPeer.
  private holding = false;
  private resolveRearm: (() => void) | undefined;
  private rejectRearm: ((e: Error) => void) | undefined;
  private heldPeer: { client: SignalClient; envelope: Envelope } | undefined;
  private heldError: Error | undefined;
  private attached: { client: SignalClient; handlers: [string, (env: Envelope) => void][] } | undefined;
  private pingTimer: ReturnType<typeof setInterval> | undefined;
  private pongTimer: ReturnType<typeof setTimeout> | undefined;
  private expiryTimer: ReturnType<typeof setTimeout> | undefined;
  private legacyTimer: ReturnType<typeof setTimeout> | undefined;
  private sleepWake: (() => void) | undefined;
  private listenersInstalled = false;

  sessionId: string;
  iceServers: any[] | undefined;
  turnAvailable: boolean;

  private constructor(
    private readonly wsUrl: string,
    private readonly hello: Record<string, unknown>,
    client: SignalClient,
    welcome: any,
  ) {
    this._client = client;
    this.sessionId = welcome.sessionId;
    this.iceServers = welcome.iceServers;
    this.turnAvailable = !!welcome.turnAvailable;
    this.features = Array.isArray(welcome.features) ? welcome.features : [];
    this.token = typeof welcome.resumeToken === "string" && welcome.resumeToken ? welcome.resumeToken : undefined;
    this.applyTiming(welcome);
  }

  static async open(
    wsUrl: string,
    hello: Record<string, unknown>,
  ): Promise<{ sender: ResumableSender; welcome: Envelope }> {
    const client = await SignalClient.connect(wsUrl);
    try {
      client.send("hello", { ...hello, resume: true });
      const welcome = await waitForWelcome(client, 30_000);
      return { sender: new ResumableSender(wsUrl, hello, client, welcome.payload || {}), welcome };
    } catch (err) {
      client.close();
      if (err instanceof SignalError) throw new Error(err.message);
      throw err;
    }
  }

  get client(): SignalClient { return this._client; }

  // Local wall-clock unix ms when the link expires; 0 when the server did not
  // say. Derived from the server's clock so a skewed device clock is harmless.
  get linkExpiresAt(): number { return this.linkExpiresAtMs > 0 ? this.linkExpiresAtMs - this.offsetMs : 0; }

  private applyTiming(welcome: any): void {
    if (typeof welcome.serverTime === "number" && welcome.serverTime > 0) {
      this.offsetMs = welcome.serverTime * 1000 - Date.now();
    }
    if (typeof welcome.linkExpiresAt === "number") this.linkExpiresAtMs = welcome.linkExpiresAt * 1000;
  }

  get resumable(): boolean { return !!this.token; }

  // A paired link can be re-armed only when a resume token exists.
  get canRearm(): boolean { return !!this.token && !this.disposed; }

  setFileInfo(payload: unknown): void {
    this.fileInfo = payload;
    this._client.send("file-info", payload);
  }

  waitForPeer(
    onState: (s: ReconnectState) => void,
  ): Promise<{ client: SignalClient; envelope: Envelope }> {
    if (this.heldError) {
      const err = this.heldError;
      this.heldError = undefined;
      return Promise.reject(err);
    }
    if (this.heldPeer) {
      const peer = this.heldPeer;
      this.heldPeer = undefined;
      return Promise.resolve(peer);
    }
    if (this.holding) {
      // Adopt the wait a re-arm already started.
      if (this.resolveWait) return Promise.reject(new Error("Already waiting for a receiver"));
      this.holding = false;
      this.onState = onState;
      return new Promise((resolve, reject) => {
        this.resolveWait = resolve;
        this.rejectWait = reject;
      });
    }
    if (this.waiting) return Promise.reject(new Error("Already waiting for a receiver"));
    this.waiting = true;
    this.onState = onState;
    return new Promise((resolve, reject) => {
      this.resolveWait = resolve;
      this.rejectWait = reject;
      if (this.disposed) { this.fail(new Error("Connection closed while waiting for peer-joined")); return; }
      if (this.token) {
        if (this.linkExpiresAtMs > 0) {
          const ms = this.linkExpiresAt - Date.now();
          if (ms <= 0) { this.fail(new Error("This link has expired.")); return; }
          this.expiryTimer = setTimeout(() => this.fail(new Error("This link has expired.")), Math.min(ms, MAX_TIMER_MS));
        }
      } else {
        this.legacyTimer = setTimeout(() => this.fail(new Error("Timeout waiting for peer-joined")), LEGACY_WAIT_MS);
      }
      window.addEventListener("online", this.onOnline);
      document.addEventListener("visibilitychange", this.onVisible);
      this.listenersInstalled = true;
      if (this._client.closed) {
        this.onDrop();
        return;
      }
      this.attach(this._client);
      this.startLiveness();
    });
  }

  // Abandon the current (paired) socket without ending the link, then resume
  // on a new socket with the same session ID and a fresh pairing slot. The
  // returned promise resolves once the link is waiting again; call waitForPeer
  // next. Rejects with the reconnect loop's terminal errors (expired, closed).
  rearm(onState?: (s: ReconnectState) => void): Promise<void> {
    if (!this.token) return Promise.reject(new Error("This link cannot be re-armed"));
    if (this.disposed) return Promise.reject(new Error("Connection closed while waiting for peer-joined"));
    if (this.waiting || this.holding) return Promise.reject(new Error("Already waiting for a receiver"));
    this.heldPeer = this.heldError = undefined;
    this.waiting = true;
    this.holding = true;
    this.reconnecting = true;
    this.onState = onState;
    // No close message: the server must treat this as a plain socket drop.
    this._client.close();
    return new Promise((resolve, reject) => {
      this.resolveRearm = resolve;
      this.rejectRearm = reject;
      if (this.linkExpiresAtMs > 0) {
        const ms = this.linkExpiresAt - Date.now();
        if (ms <= 0) { this.fail(new Error("This link has expired.")); return; }
        this.expiryTimer = setTimeout(() => this.fail(new Error("This link has expired.")), Math.min(ms, MAX_TIMER_MS));
      }
      window.addEventListener("online", this.onOnline);
      document.addEventListener("visibilitychange", this.onVisible);
      this.listenersInstalled = true;
      void this.reconnectLoop(true);
    });
  }

  // Best-effort explicit end of the link.
  closeLink(reason: "cancel" | "done"): void {
    if (!this.token) return;
    this._client.send("close", { reason });
  }

  // Stop everything and close the current client.
  dispose(): void {
    this.disposed = true;
    const rejectRearm = this.rejectRearm;
    this.resolveRearm = this.rejectRearm = undefined;
    this.stopWaiting();
    rejectRearm?.(new Error("Connection closed while waiting for peer-joined"));
    this.sleepWake?.();
    this._client.close();
  }

  // ─── internals ────────────────────────────────────────────

  // Pings only matter when a drop can be repaired by resuming.
  private hasPing(): boolean { return !!this.token && this.features.includes("ping"); }

  private attach(client: SignalClient): void {
    this.detach();
    const onPeer = (env: Envelope) => this.succeed(client, env);
    const onClose = () => this.onDrop();
    const onError = (env: Envelope) => {
      const p = env.payload || {};
      this.fail(new Error(p.message || p.code || "Server error"));
    };
    const onAny = () => this.clearPongTimer();
    const handlers: [string, (env: Envelope) => void][] = [
      ["peer-joined", onPeer], ["_closed", onClose], ["_error", onClose], ["error", onError], ["*", onAny],
    ];
    for (const [type, h] of handlers) client.on(type, h);
    this.attached = { client, handlers };
  }

  private detach(): void {
    if (!this.attached) return;
    for (const [type, h] of this.attached.handlers) this.attached.client.removeHandler(type, h);
    this.attached = undefined;
  }

  private startLiveness(): void {
    this.stopLiveness();
    if (!this.hasPing()) return;
    this.pingTimer = setInterval(() => this.probe(PONG_TIMEOUT_MS), PING_INTERVAL_MS);
  }

  private stopLiveness(): void {
    clearInterval(this.pingTimer);
    this.pingTimer = undefined;
    this.clearPongTimer();
  }

  private clearPongTimer(): void {
    clearTimeout(this.pongTimer);
    this.pongTimer = undefined;
  }

  // Send a ping; if nothing arrives in time the socket is presumed dead.
  private probe(timeoutMs: number): void {
    if (!this.waiting || this.reconnecting || this.disposed) return;
    if (this._client.closed) { this.onDrop(); return; }
    if (!this.hasPing()) return;
    if (this.pongTimer) return; // a probe is already pending
    this._client.send("ping");
    this.pongTimer = setTimeout(() => {
      this.pongTimer = undefined;
      log("signaling liveness check failed; reconnecting");
      this.onDrop();
    }, timeoutMs);
  }

  private onOnline = (): void => {
    if (!this.waiting || this.reconnecting) return;
    if (this.hasPing()) this.probe(PROBE_TIMEOUT_MS);
  };

  private onVisible = (): void => {
    if (document.visibilityState !== "visible") return;
    this.onOnline();
  };

  private onDrop(): void {
    if (!this.waiting || this.reconnecting || this.disposed) return;
    if (!this.token) {
      this.fail(new Error("Connection closed while waiting for peer-joined"));
      return;
    }
    this.reconnecting = true;
    this.detach();
    this.stopLiveness();
    this._client.close();
    this.onState?.("reconnecting");
    void this.reconnectLoop();
  }

  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => {
      const done = () => { clearTimeout(t); this.sleepWake = undefined; resolve(); };
      const t = setTimeout(done, ms);
      this.sleepWake = done;
    });
  }

  private async reconnectLoop(immediate = false): Promise<void> {
    let delay = BACKOFF_START_MS;
    while (this.waiting && !this.disposed) {
      if (this.linkExpiresAtMs > 0 && Date.now() >= this.linkExpiresAt) {
        this.fail(new Error("This link has expired."));
        return;
      }
      if (immediate) immediate = false;
      else await this.sleep(delay * (0.5 + Math.random() * 0.5));
      if (!this.waiting || this.disposed) return;
      let client: SignalClient | undefined;
      try {
        client = await connectWithTimeout(this.wsUrl, CONNECT_TIMEOUT_MS);
        client.send("resume", {
          version: PROTOCOL_VERSION,
          sessionId: this.sessionId,
          token: this.token,
          clientType: this.hello.clientType,
        });
        const welcome = (await waitForWelcome(client, WELCOME_TIMEOUT_MS)).payload || {};
        if (!this.waiting || this.disposed) { client.close(); return; }
        if (typeof welcome.resumeToken === "string" && welcome.resumeToken) this.token = welcome.resumeToken;
        this.applyTiming(welcome);
        if (welcome.iceServers) this.iceServers = welcome.iceServers;
        if (Array.isArray(welcome.features)) this.features = welcome.features;
        this._client = client;
        this.reconnecting = false;
        this.attach(client);
        if (this.fileInfo !== undefined) client.send("file-info", this.fileInfo);
        this.startLiveness();
        this.onState?.("reconnected");
        const resolveRearm = this.resolveRearm;
        this.resolveRearm = this.rejectRearm = undefined;
        resolveRearm?.();
        return;
      } catch (err) {
        client?.close();
        if (err instanceof SignalError) {
          if (!RETRYABLE_CODES.has(err.code ?? "")) {
            this.fail(new Error(terminalMessage(err)));
            return;
          }
          delay = Math.max(delay, err.retryAfterMs ?? 0);
        }
        log("resume attempt failed:", (err as Error).message);
        delay = Math.min(delay * 2, BACKOFF_MAX_MS);
      }
    }
  }

  private stopWaiting(): void {
    this.waiting = false;
    this.holding = false;
    this.reconnecting = false;
    this.detach();
    this.stopLiveness();
    clearTimeout(this.expiryTimer);
    clearTimeout(this.legacyTimer);
    this.expiryTimer = this.legacyTimer = undefined;
    if (this.listenersInstalled) {
      window.removeEventListener("online", this.onOnline);
      document.removeEventListener("visibilitychange", this.onVisible);
      this.listenersInstalled = false;
    }
    this.sleepWake?.();
  }

  private succeed(client: SignalClient, envelope: Envelope): void {
    if (!this.waiting) return;
    const resolve = this.resolveWait;
    if (!resolve) {
      // Re-armed and joined before waitForPeer was called.
      this.stopWaiting();
      this.onState = undefined;
      this.heldPeer = { client, envelope };
      return;
    }
    this.stopWaiting();
    this.resolveWait = this.rejectWait = this.onState = undefined;
    resolve?.({ client, envelope });
  }

  private fail(err: Error): void {
    if (!this.waiting) return;
    const reject = this.rejectWait ?? this.rejectRearm;
    this.stopWaiting();
    this.resolveWait = this.rejectWait = this.onState = undefined;
    this.resolveRearm = this.rejectRearm = undefined;
    if (reject) reject(err);
    else this.heldError = err; // re-armed, waiting for waitForPeer to be called
  }
}
