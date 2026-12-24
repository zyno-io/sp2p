// SPDX-License-Identifier: MIT

import type {
  AcceptResult,
  AppInfo,
  OpenResult,
  Snapshot,
  StateEvent,
} from "../bindings/github.com/zyno-io/sp2p/apps/desktop/internal/service/index.js";

export type { AcceptResult, AppInfo, OpenResult, Snapshot, StateEvent };
export type {
  Approval,
  LinkState,
  Rearm,
  TransferState,
} from "../bindings/github.com/zyno-io/sp2p/apps/desktop/internal/service/index.js";

// Api mirrors the bound UI and Native services plus the state event stream.
// The Wails adapter and the fake (screenshot) adapter both implement it.
export interface Api {
  appInfo(): Promise<AppInfo>;
  snapshot(): Promise<Snapshot>;
  // Returns an unsubscribe function.
  onState(cb: (ev: StateEvent) => void): () => void;

  openLink(input: string): Promise<OpenResult>;
  retryPreview(linkId: string): Promise<void>;
  acceptLink(linkId: string, previewRev: number): Promise<AcceptResult>;
  declineLink(linkId: string): Promise<void>;
  cancel(transferId: string): Promise<void>;
  answerRelay(transferId: string, allow: boolean): Promise<void>;
  approve(transferId: string, allow: boolean): Promise<void>;
  dismiss(id: string): Promise<void>;

  pickFilesAndSend(): Promise<void>;
  pickFolderAndSend(): Promise<void>;
  pickDestination(linkId: string): Promise<void>;
  pasteLink(): Promise<OpenResult>;
  copyLink(transferId: string): Promise<void>;
  reveal(transferId: string): Promise<void>;
  // Opens the default server's download for this OS (the Go side builds the URL).
  openUpdate(): Promise<void>;
  // Opens the privacy policy in the browser.
  openPrivacy(): Promise<void>;
  // Quits and relaunches into the update that is ready. "ok", "busy" (a
  // transfer or share link is live) or "unavailable".
  restartToUpdate(): Promise<string>;
}
