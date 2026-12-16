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
