#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Captures the SP2P window to $SHOTS_DIR/NAME.png (best effort: callers treat a
# failure as a warning, never as a test failure).
#
#   HELPER=path/to/mac-helper scripts/ci/capture-macos.sh NAME [PID]
#
# SHOTS_DIR defaults to apps/desktop/native-screenshots/macos. PID defaults to
# the running sp2p-desktop process.
set -euo pipefail

NAME="${1:-}"
if ! [[ "$NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "usage: $0 NAME [PID] (NAME is [A-Za-z0-9._-]+)" >&2
  exit 2
fi
DESKTOP="$(cd "$(dirname "$0")/../.." && pwd)"
SHOTS_DIR="${SHOTS_DIR:-$DESKTOP/native-screenshots/macos}"
HELPER="${HELPER:-${RUNNER_TEMP:-/tmp}/mac-helper}"
PID="${2:-$(pgrep -x sp2p-desktop | head -n1 || true)}"
if [ -z "$PID" ]; then
  echo "capture $NAME: sp2p-desktop is not running" >&2
  exit 1
fi

mkdir -p "$SHOTS_DIR"
sleep 1 # let the window settle

wid=""
for _ in $(seq 1 10); do
  if wid="$("$HELPER" window-id "$PID" 2>/dev/null)" && [ -n "$wid" ]; then
    break
  fi
  wid=""
  sleep 0.5
done
if [ -z "$wid" ]; then
  echo "capture $NAME: no on-screen window for pid $PID" >&2
  exit 1
fi

out="$SHOTS_DIR/$NAME.png"
screencapture -l"$wid" -o -x "$out"
if [ ! -s "$out" ]; then
  echo "capture $NAME: screencapture wrote nothing" >&2
  exit 1
fi
echo "captured $NAME ($(wc -c <"$out" | tr -d ' ') bytes)"
