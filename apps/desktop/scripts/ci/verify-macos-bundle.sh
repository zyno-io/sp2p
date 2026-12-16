#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Asserts the packaged SP2P.app is what S1 promises: universal, minos 13.0,
# the hand-owned Info.plist keys, and an ad-hoc signature with the hardened
# runtime. Appends per-slice sizes to $GITHUB_STEP_SUMMARY when set.
#
#   scripts/ci/verify-macos-bundle.sh bin/SP2P.app
set -euo pipefail

APP="${1:-}"
if [ -z "$APP" ] || [ ! -d "$APP" ]; then
  echo "usage: $0 PATH_TO_SP2P.app" >&2
  exit 2
fi
APP="$(cd "$APP" && pwd)"
PLIST="$APP/Contents/Info.plist"
BIN="$APP/Contents/MacOS/sp2p-desktop"
PB=/usr/libexec/PlistBuddy

errors=0
bad() {
  echo "FAIL: $*" >&2
  errors=$((errors + 1))
}
ok() { echo "ok: $*"; }

# Compares a PlistBuddy value with the expectation.
expect() {
  local key="$1" want="$2" got
  if ! got="$("$PB" -c "Print :$key" "$PLIST" 2>/dev/null)"; then
    bad "plist key missing: $key"
  elif [ "$got" != "$want" ]; then
    bad "plist $key = '$got', want '$want'"
  else
    ok "$key = $want"
  fi
}
expect_nonempty() {
  local key="$1" got
  got="$("$PB" -c "Print :$key" "$PLIST" 2>/dev/null || true)"
  if [ -z "$got" ]; then bad "plist key missing or empty: $key"; else ok "$key is set"; fi
}

echo "== binary"
[ -x "$BIN" ] || { echo "FAIL: missing executable $BIN" >&2; exit 1; }
archs="$(lipo -archs "$BIN" | tr ' ' '\n' | sort | tr '\n' ' ' | sed 's/ $//')"
if [ "$archs" = "arm64 x86_64" ]; then ok "archs: $archs"; else bad "archs '$archs', want 'arm64 x86_64'"; fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
{
  echo "### macOS bundle slices"
  echo
  echo "| Slice | minos | Size |"
  echo "|---|---|---|"
} >"$tmp/summary.md"
for arch in arm64 x86_64; do
  build="$(vtool -arch "$arch" -show-build "$BIN" 2>&1 || true)"
  minos="$(printf '%s\n' "$build" | awk '$1 == "minos" { print $2; exit }')"
  if [ "$minos" = "13.0" ]; then ok "$arch minos $minos"; else bad "$arch minos '$minos', want 13.0"; fi
  lipo "$BIN" -thin "$arch" -output "$tmp/slice-$arch"
  size="$(wc -c <"$tmp/slice-$arch" | tr -d ' ')"
  echo "$arch slice: $size bytes"
  echo "| $arch | ${minos:-?} | $((size / 1024)) KiB |" >>"$tmp/summary.md"
done

echo "== Info.plist"
if plutil -lint "$PLIST" >/dev/null; then ok "plutil -lint"; else bad "plutil -lint"; fi
expect CFBundleIdentifier io.zyno.sp2p
expect CFBundleName SP2P
expect CFBundleDisplayName SP2P
expect CFBundleExecutable sp2p-desktop
expect CFBundlePackageType APPL
expect CFBundleIconFile icons
expect LSMinimumSystemVersion 13.0
expect NSHighResolutionCapable true
expect CFBundleURLTypes:0:CFBundleURLName io.zyno.sp2p
expect CFBundleURLTypes:0:CFBundleURLSchemes:0 sp2p
expect CFBundleDocumentTypes:0:CFBundleTypeName "Any item"
expect CFBundleDocumentTypes:0:CFBundleTypeRole Viewer
expect CFBundleDocumentTypes:0:LSHandlerRank Alternate
expect CFBundleDocumentTypes:0:LSItemContentTypes:0 public.item
expect CFBundleDocumentTypes:0:LSItemContentTypes:1 public.data
expect CFBundleDocumentTypes:0:LSItemContentTypes:2 public.folder
expect_nonempty NSLocalNetworkUsageDescription
expect_nonempty NSDownloadsFolderUsageDescription
expect_nonempty NSDesktopFolderUsageDescription
expect_nonempty NSDocumentsFolderUsageDescription
expect_nonempty CFBundleVersion
short="$("$PB" -c "Print :CFBundleShortVersionString" "$PLIST" 2>/dev/null || true)"
if [[ "$short" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then ok "CFBundleShortVersionString = $short"; else bad "CFBundleShortVersionString '$short' is not x.y.z"; fi
if "$PB" -c "Print :CFBundleIconName" "$PLIST" >/dev/null 2>&1; then bad "CFBundleIconName must be absent (no Assets.car)"; else ok "no CFBundleIconName"; fi
if [ -f "$APP/Contents/Resources/icons.icns" ]; then ok "icons.icns present"; else bad "icons.icns missing"; fi

echo "== signature"
if codesign --verify --deep --strict "$APP"; then ok "codesign --verify --deep --strict"; else bad "codesign verify"; fi
sig="$(codesign -dv "$APP" 2>&1 || true)"
flags="$(awk '/^CodeDirectory/ { print; exit }' <<<"$sig")"
if [[ "$flags" == *adhoc* && "$flags" == *runtime* ]]; then
  ok "signature flags: adhoc + runtime"
else
  bad "expected adhoc,runtime flags, got: $flags"
fi
if grep -q '^Authority=' <<<"$sig"; then bad "unexpected signing Authority (S1 is ad-hoc only)"; else ok "no Authority (ad-hoc)"; fi

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$tmp/summary.md" >>"$GITHUB_STEP_SUMMARY"
  echo >>"$GITHUB_STEP_SUMMARY"
fi

if [ "$errors" -ne 0 ]; then
  echo "$errors check(s) failed" >&2
  exit 1
fi
echo "bundle OK"
