#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Builds the appcore xcframework (iOS device + simulator) with gomobile and
# prints the size of each slice. Needs macOS with Xcode.
#
#   scripts/apps/build-xcframework.sh [VERSION]
set -euo pipefail

cd "$(dirname "$0")/../.."
VERSION="${1:-${VERSION:-dev}}"
OUT=build/apps/Appcore.xcframework

export CGO_ENABLED=1
rm -rf "$OUT"
mkdir -p build/apps

go tool gomobile init
go tool gomobile bind \
  -target ios,iossimulator \
  -iosversion 17.0 \
  -o "$OUT" \
  -ldflags "-s -w -X github.com/zyno-io/sp2p/appcore.version=${VERSION}" \
  ./appcore

size_of() { stat -f %z "$1" 2>/dev/null || stat -c %s "$1"; }
human() { awk -v b="$1" 'BEGIN { printf "%.1f MiB (%d bytes)", b / 1048576, b }'; }

echo "Slice sizes:"
for slice in "$OUT"/*/; do
  [ -d "$slice" ] || continue
  bin="$(find "$slice" -type f -name Appcore | head -1)"
  [ -n "$bin" ] || continue
  echo "  $(basename "$slice"): $(human "$(size_of "$bin")")"
  case "$(basename "$slice")" in
    ios-arm64)
      thin="$(mktemp -d)/Appcore-arm64"
      lipo -thin arm64 "$bin" -output "$thin" 2>/dev/null || cp "$bin" "$thin"
      echo "  ios-arm64 thinned arm64: $(human "$(size_of "$thin")")"
      ;;
  esac
done
