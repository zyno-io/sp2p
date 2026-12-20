#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Builds the appcore xcframework (iOS device + simulator) with gomobile and
# prints the size of each slice. Needs macOS with Xcode.
#
# gomobile and gobind come from the pinned scripts/apps/bind module; gobind is
# installed into a temporary directory, so nothing outside the repo and the
# temp dir is written (besides the Go build and module caches).
#
#   scripts/apps/build-xcframework.sh [VERSION]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${1:-${VERSION:-dev}}"
OUT="$ROOT/build/apps/Appcore.xcframework"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

export CGO_ENABLED=1
rm -rf "$OUT"
mkdir -p "$ROOT/build/apps"

cd "$ROOT/scripts/apps/bind"
GOBIN="$tmp/bin" go install golang.org/x/mobile/cmd/gobind
PATH="$tmp/bin:$PATH" go tool gomobile bind \
  -target ios,iossimulator \
  -iosversion 17.0 \
  -o "$OUT" \
  -ldflags "-s -w -X github.com/zyno-io/sp2p/appcore.version=${VERSION}" \
  github.com/zyno-io/sp2p/appcore

human() { awk -v b="$1" 'BEGIN { printf "%.1f MiB (%d bytes)", b / 1048576, b }'; }

# Each slice is already a single static archive per platform (the simulator
# slice holds arm64 + x86_64). These are pre-link sizes; an App Thinning Size
# Report from Xcode gives the size the linked app actually adds.
echo "Slice sizes (static archive):"
for slice in "$OUT"/*/; do
  [ -d "$slice" ] || continue
  bin="$(find "$slice" -type f -name Appcore | head -1)"
  [ -n "$bin" ] || continue
  echo "  $(basename "$slice"): $(human "$(wc -c < "$bin" | tr -d ' ')")"
done
