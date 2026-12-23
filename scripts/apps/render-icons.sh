#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Renders every app and site icon from web/favicon.svg. Commit the results.
# Needs macOS (iconutil), rsvg-convert and ImageMagick.
#
# The Android launcher icon is a vector drawable with the same paths, scaled
# into the adaptive icon's 72dp visible area: ic_launcher_foreground.xml. Edit
# it by hand when the drawing changes.
set -euo pipefail
cd "$(dirname "$0")/../.."

SRC=web/favicon.svg
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Rounded, transparent corners: web, plugin, Windows.
rsvg-convert -w 256 "$SRC" -o web/icon.png
cp web/icon.png plugins/sp2p/icon.png
ICO=()
for s in 256 128 64 48 32 16; do
  rsvg-convert -w "$s" "$SRC" -o "$TMP/win-$s.png"
  ICO+=("$TMP/win-$s.png")
done
magick "${ICO[@]}" apps/desktop/build/windows/icon.ico

# Full bleed and opaque: iOS applies its own mask.
sed 's/ rx="[0-9.]*"//' "$SRC" > "$TMP/square.svg"
rsvg-convert -w 1024 "$TMP/square.svg" -o "$TMP/ios.png"
magick "$TMP/ios.png" -background '#0c0d10' -alpha remove -alpha off -define png:color-type=2 -strip \
  apps/apple/App/Assets.xcassets/AppIcon.appiconset/AppIcon.png

# macOS: an 824 px tile centered on a 1024 px transparent canvas.
SET="$TMP/icons.iconset"
mkdir "$SET"
mac() { # mac PIXELS OUTPUT
  local body=$(( ($1 * 824 + 512) / 1024 ))
  rsvg-convert -w "$body" "$SRC" -o "$TMP/body.png"
  magick "$TMP/body.png" -background none -gravity center -extent "$1x$1" -define png:color-type=6 "$2"
}
for s in 16 32 128 256 512; do
  mac "$s" "$SET/icon_${s}x${s}.png"
  mac "$((s * 2))" "$SET/icon_${s}x${s}@2x.png"
done
iconutil -c icns "$SET" -o apps/desktop/build/darwin/icons.icns
mac 1024 apps/desktop/build/appicon.png
