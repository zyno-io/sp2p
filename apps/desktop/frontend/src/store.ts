// SPDX-License-Identifier: MIT

import type { LinkState, Snapshot, StateEvent, TransferState } from "./api";

export type Item =
  | { kind: "link"; link: LinkState }
  | { kind: "transfer"; transfer: TransferState };

// Store merges the snapshot and the event stream. Every item carries a rev;
// the highest rev per ID wins, and removed IDs keep a tombstone so an older
// event cannot bring them back.
export class Store {
  private links = new Map<string, LinkState>();
  private transfers = new Map<string, TransferState>();
  private tombstones = new Map<string, number>();

  // Highest app version a default-server transfer reported, with the rev it
  // arrived at (a snapshot older than that rev must not clear it).
  update = "";
  // The updater's state: a verified version waiting for a restart, and a
  // message when the newest version needs a manual download.
  updateReady = "";
  updateError = "";
  private updateRev = 0;

  applyEvent(ev: StateEvent): void {
    if (ev.updateStatus && ev.rev > this.updateRev) {
      // The whole update status, including clears.
      this.update = ev.updateAvailable;
      this.updateReady = ev.updateReady;
      this.updateError = ev.updateError;
      this.updateRev = ev.rev;
    } else if (ev.updateAvailable && ev.rev > this.updateRev) {
      this.update = ev.updateAvailable;
      this.updateRev = ev.rev;
    }
    if (ev.link) this.putLink(ev.link);
    if (ev.transfer) this.putTransfer(ev.transfer);
    if (ev.removed) this.remove(ev.removed, ev.rev);
  }

  applySnapshot(snap: Snapshot): void {
    if (snap.rev >= this.updateRev) {
      this.update = snap.updateAvailable;
      this.updateReady = snap.updateReady;
      this.updateError = snap.updateError;
      this.updateRev = snap.rev;
    }
    const seen = new Set<string>();
    for (const l of snap.links ?? []) {
      seen.add(l.id);
      this.putLink(l);
    }
    for (const t of snap.transfers ?? []) {
      seen.add(t.id);
      this.putTransfer(t);
    }
    // Anything at or below the snapshot rev that the snapshot lacks is gone.
    for (const [id, l] of this.links) {
      if (!seen.has(id) && l.rev <= snap.rev) this.remove(id, snap.rev);
    }
    for (const [id, t] of this.transfers) {
      if (!seen.has(id) && t.rev <= snap.rev) this.remove(id, snap.rev);
    }
  }

  // busy is true while a transfer or share link is live; restarting then
  // would cancel it.
  busy(): boolean {
    for (const t of this.transfers.values()) {
      if (t.status !== "done" && t.status !== "failed" && t.status !== "cancelled") return true;
    }
    return false;
  }

  // items returns the visible cards, newest first. Accepted links are hidden
  // (their transfer card replaces them).
  items(): Item[] {
    const out: { seq: number; id: string; item: Item }[] = [];
    for (const link of this.links.values()) {
      if (link.status === "accepted") continue;
      out.push({ seq: link.seq, id: link.id, item: { kind: "link", link } });
    }
    for (const transfer of this.transfers.values()) {
      out.push({ seq: transfer.seq, id: transfer.id, item: { kind: "transfer", transfer } });
    }
    out.sort((a, b) => b.seq - a.seq || (a.id < b.id ? -1 : 1));
    return out.map((o) => o.item);
  }

  private putLink(l: LinkState): void {
    if (this.stale(l.id, l.rev, this.links.get(l.id)?.rev)) return;
    this.links.set(l.id, l);
  }

  private putTransfer(t: TransferState): void {
    if (this.stale(t.id, t.rev, this.transfers.get(t.id)?.rev)) return;
    this.transfers.set(t.id, t);
  }

  private stale(id: string, rev: number, have: number | undefined): boolean {
    const dead = this.tombstones.get(id);
    if (dead !== undefined && rev <= dead) return true;
    return have !== undefined && rev <= have;
  }

  private remove(id: string, rev: number): void {
    const have = this.links.get(id)?.rev ?? this.transfers.get(id)?.rev;
    if (have !== undefined && have > rev) return;
    const prev = this.tombstones.get(id);
    if (prev === undefined || rev > prev) this.tombstones.set(id, rev);
    this.links.delete(id);
    this.transfers.delete(id);
  }
}
