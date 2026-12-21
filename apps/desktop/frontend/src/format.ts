// SPDX-License-Identifier: MIT

const UNITS = ["KiB", "MiB", "GiB", "TiB"];

// formatSize renders a byte count. A negative size means "unknown".
export function formatSize(bytes: number): string {
  if (bytes < 0) return "unknown size";
  if (bytes < 1024) return `${bytes} B`;
  let v = bytes / 1024;
  let i = 0;
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${UNITS[i]}`;
}

export function percent(done: number, total: number): number {
  if (total <= 0) return 0;
  return Math.max(0, Math.min(100, Math.floor((done / total) * 100)));
}

export function formatDuration(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m`;
}

export function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

// describe summarizes a payload: "12.4 MiB · 3 files".
export function describe(size: number, isFolder: boolean, fileCount: number): string {
  const parts: string[] = [];
  if (size >= 0) parts.push(formatSize(size));
  if (isFolder || fileCount > 1) parts.push(plural(fileCount, "file", "files"));
  return parts.join(" · ");
}

// formatExpiry says when a link expires as a clock time: "today at 3:45 PM",
// "tomorrow at 9:10 AM" or "Fri at 9:10 AM". Cards re-render only on state
// changes, so it avoids countdowns that would go stale. It returns "" for an
// unknown (0) or past deadline.
export function formatExpiry(expiresMs: number, nowMs: number = Date.now()): string {
  const left = expiresMs - nowMs;
  if (expiresMs <= 0 || left <= 0) return "";
  const at = new Date(expiresMs);
  const time = at.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  const day = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const days = Math.round((day(at) - day(new Date(nowMs))) / 86_400_000);
  if (days === 0) return `today at ${time}`;
  if (days === 1) return `tomorrow at ${time}`;
  return `${at.toLocaleDateString([], { weekday: "short" })} at ${time}`;
}
