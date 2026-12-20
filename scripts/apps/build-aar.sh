#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Builds the appcore Android archive with gomobile, prints each ABI's .so
# size, and verifies 16 KB page alignment of every LOAD segment (required by
# Google Play for targetSdk 35+). Exits non-zero if alignment fails.
#
#   scripts/apps/build-aar.sh [VERSION]
#
# Needs ANDROID_HOME (or ANDROID_SDK_ROOT) with an NDK, and a JDK.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${1:-${VERSION:-dev}}"
OUT="$ROOT/build/apps/appcore.aar"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"

if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  # Newest installed NDK.
  ANDROID_NDK_HOME="$(ls -d "$SDK"/ndk/*/ 2>/dev/null | sort -V | tail -1 || true)"
  ANDROID_NDK_HOME="${ANDROID_NDK_HOME%/}"
fi
[ -d "${ANDROID_NDK_HOME:-}" ] || { echo "no Android NDK found (set ANDROID_NDK_HOME)" >&2; exit 1; }
export ANDROID_HOME="$SDK" ANDROID_NDK_HOME
export CGO_ENABLED=1

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# The Go external linker defaults to 4 KB pages; force 16 KB segment alignment
# (override with EXTLDFLAGS). Verified below.
EXTLDFLAGS="${EXTLDFLAGS--Wl,-z,max-page-size=16384}"
# -checklinkname=0: github.com/wlynxg/anet (pulled in by pion) reaches into
# net.zoneCache with //go:linkname, which the linker rejects on Android without it.
LDFLAGS="-checklinkname=0 -s -w -X github.com/zyno-io/sp2p/appcore.version=${VERSION}"
if [ -n "${EXTLDFLAGS:-}" ]; then
  LDFLAGS="$LDFLAGS -extldflags=${EXTLDFLAGS}"
fi

rm -f "$OUT"
mkdir -p "$ROOT/build/apps"

# gomobile and gobind are pinned by scripts/apps/bind; gobind is installed into
# a temp dir so bind never picks up an unpinned one from PATH or GOBIN.
cd "$ROOT/scripts/apps/bind"
GOBIN="$tmp/bin" go install golang.org/x/mobile/cmd/gobind
PATH="$tmp/bin:$PATH" go tool gomobile bind \
  -target android \
  -androidapi 29 \
  -javapkg io.zyno.sp2p.core \
  -o "$OUT" \
  -ldflags "$LDFLAGS" \
  github.com/zyno-io/sp2p/appcore

READELF="${READELF:-$(ls "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-readelf | head -1)}"
unzip -q "$OUT" 'jni/*' -d "$tmp"

size_of() { wc -c < "$1" | tr -d ' '; }
human() { awk -v b="$1" 'BEGIN { printf "%.1f MiB (%d bytes)", b / 1048576, b }'; }

echo "AAR: $(human "$(size_of "$OUT")")"
fail=0
count=0
for so in "$tmp"/jni/*/*.so; do
  [ -f "$so" ] || continue
  count=$((count + 1))
  abi="$(basename "$(dirname "$so")")"
  echo "  $abi/$(basename "$so"): $(human "$(size_of "$so")")"
  # Every LOAD segment's Align (last column) must be >= 0x4000. Only the
  # 64-bit ABIs are required to be 16 KB aligned; 32-bit ones are reported only.
  case "$abi" in arm64-v8a|x86_64) required=1 ;; *) required=0 ;; esac
  # Fail closed: a readelf failure or a library with no LOAD segments is an error.
  if ! segments="$("$READELF" -lW "$so")"; then
    echo "    16 KB alignment: FAIL (readelf failed)"
    fail=1
    continue
  fi
  # (portable awk: no strtonum; the value is 0x-prefixed hex)
  report="$(printf '%s\n' "$segments" | awk '
    $1 == "LOAD" {
      loads++
      v = $NF; sub(/^0x/, "", v); n = 0
      for (i = 1; i <= length(v); i++) n = n * 16 + index("0123456789abcdef", tolower(substr(v, i, 1))) - 1
      if (n < 16384) bad = bad " " $NF
    }
    END { printf "%d%s", loads, bad }')"
  loads="${report%% *}"
  bad=""
  case "$report" in *" "*) bad="${report#* }" ;; esac
  loads="${loads%% *}"
  if [ "${loads:-0}" -lt 1 ]; then
    echo "    16 KB alignment: FAIL (no LOAD segments found)"
    fail=1
  elif [ -n "$bad" ] && [ "$required" -eq 1 ]; then
    echo "    16 KB alignment: FAIL (LOAD align $bad)"
    fail=1
  elif [ -n "$bad" ]; then
    echo "    16 KB alignment: not aligned (LOAD align $bad; not required for $abi)"
  else
    echo "    16 KB alignment: ok ($loads LOAD segments)"
  fi
done
if [ "$count" -lt 1 ]; then
  echo "no .so files found in the AAR" >&2
  exit 1
fi
if [ "$fail" -ne 0 ]; then
  echo "16 KB alignment check failed (EXTLDFLAGS='$EXTLDFLAGS')" >&2
  exit 1
fi
