#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Builds Appcore.xcframework with gomobile, puts it where SP2PKit expects it,
# and generates SP2P.xcodeproj with XcodeGen. Needs macOS, Xcode, Go, xcodegen.
#
#   apps/apple/scripts/build.sh [VERSION]
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
VERSION="${1:-${VERSION:-dev}}"
DEST="$HERE/Packages/SP2PKit/Appcore.xcframework"

"$ROOT/scripts/apps/build-xcframework.sh" "$VERSION"

rm -rf "$DEST"
cp -R "$ROOT/build/apps/Appcore.xcframework" "$DEST"
echo "Placed $DEST"

command -v xcodegen >/dev/null || { echo "xcodegen not found (brew install xcodegen)" >&2; exit 1; }
cd "$HERE"
xcodegen generate --spec project.yml
echo "Generated $HERE/SP2P.xcodeproj"
