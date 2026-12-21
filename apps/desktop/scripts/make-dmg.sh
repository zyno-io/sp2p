#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Packages SP2P.app into a compressed DMG (SP2P.app plus an /Applications
# symlink) with hdiutil only.
#
#   scripts/make-dmg.sh [APP_PATH [OUT_DMG]]
#
# Defaults: bin/SP2P.app -> bin/sp2p-desktop_darwin_universal.dmg. The asset
# name is what internal/server/releases.go and the /dl redirect expect.
set -euo pipefail

# Explicit arguments are relative to the caller's cwd: resolve them before the cd.
abs() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$PWD" "$1" ;; esac; }
[ $# -ge 1 ] && APP="$(abs "$1")"
[ $# -ge 2 ] && OUT="$(abs "$2")"

cd "$(dirname "$0")/.."

APP="${APP:-bin/SP2P.app}"
OUT="${OUT:-bin/sp2p-desktop_darwin_universal.dmg}"

if [ ! -d "$APP" ]; then
  echo "app bundle not found: $APP" >&2
  exit 2
fi

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

# ditto preserves the bundle's signature, symlinks and xattrs.
ditto "$APP" "$stage/SP2P.app"
ln -s /Applications "$stage/Applications"

rm -f -- "$OUT"
hdiutil create -volname "SP2P" -srcfolder "$stage" -ov -format UDZO "$OUT"
echo "built $OUT"
