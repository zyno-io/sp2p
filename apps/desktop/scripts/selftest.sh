#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Local helper: runs the desktop app's --selftest against a throwaway
# sp2p-server, on arm64 and (when Rosetta works) x86_64.
#
#   scripts/selftest.sh [PATH_TO_sp2p-desktop]
#
# Default binary: bin/SP2P.app/Contents/MacOS/sp2p-desktop (apps/desktop).
# Builds the root fixtures (web, bin/sp2p, bin/sp2p-server) when missing.
set -euo pipefail

DESKTOP="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$DESKTOP/../.." && pwd)"
APP="${1:-$DESKTOP/bin/SP2P.app/Contents/MacOS/sp2p-desktop}"

if [ ! -x "$APP" ]; then
  echo "app binary not found: $APP (run scripts/build-macos.sh first)" >&2
  exit 2
fi

cd "$ROOT"
if [ -f web/dist/index.html ]; then
  echo "==> web/dist exists, skipping the web build"
else
  echo "==> building web"
  npm --prefix web ci
  npm --prefix web run build
fi
for tool in sp2p sp2p-server; do
  if [ ! -x "bin/$tool" ]; then
    echo "==> building bin/$tool"
    CGO_ENABLED=0 go build -o "bin/$tool" "./cmd/$tool"
  fi
done

tmp="$(mktemp -d)"
server_pid=""
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
  if [ -n "$server_pid" ]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

PORT="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
URL="http://127.0.0.1:$PORT"
mkdir -p "$tmp/srv"
bin/sp2p-server -addr "127.0.0.1:$PORT" -base-url "$URL" -config-dir "$tmp/srv" >"$tmp/server.log" 2>&1 &
server_pid=$!

ready=0
for _ in $(seq 1 100); do
  if curl -fsS "$URL/health" >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
if [ "$ready" -ne 1 ]; then
  echo "sp2p-server did not become healthy; log:" >&2
  cat "$tmp/server.log" >&2
  exit 1
fi

status=0
run() {
  local label="$1"
  shift
  echo "==> selftest ($label)"
  if ! "$@" --selftest --server "$URL" --peer "$ROOT/bin/sp2p" --report "$tmp/report-$label.json"; then
    echo "selftest FAILED ($label)" >&2
    status=1
  fi
  [ -f "$tmp/report-$label.json" ] && cp "$tmp/report-$label.json" "$DESKTOP/bin/selftest-$label.json" 2>/dev/null || true
}

run arm64 "$APP"
if arch -x86_64 /usr/bin/true >/dev/null 2>&1; then
  run x86_64 arch -x86_64 "$APP"
else
  echo "==> Rosetta unavailable, skipping x86_64"
fi

exit "$status"
