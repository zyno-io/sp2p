#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Builds the universal (arm64 + x86_64) SP2P.app into apps/desktop/bin/.
# Mirrors the Wails darwin Taskfile (build:native, build:universal,
# create:app:bundle) without the Taskfile's `go mod tidy` and docker branches.
#
#   scripts/build-macos.sh VERSION      e.g. 0.1.0-ci.abcd1234
#
# VERSION goes into the ldflags as given. The plist short version is its
# numeric x.y.z part; CFBundleVersion is $BUILD_NUMBER (default: that x.y.z).
# Ad-hoc signed with the hardened runtime; real signing is Phase 2b.
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="${1:-}"
if [ -z "$VERSION" ]; then
  echo "usage: $0 VERSION" >&2
  exit 2
fi
SHORT="${VERSION%%-*}"
SHORT="${SHORT%%+*}"
if ! [[ "$SHORT" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "VERSION must start with x.y.z, got: $VERSION" >&2
  exit 2
fi
BUILD_NUMBER="${BUILD_NUMBER:-$SHORT}"

APP_NAME=sp2p-desktop
BUNDLE=bin/SP2P.app
MIN_MACOS=13.0 # Go 1.27's linker sets this floor

echo "==> frontend"
(cd frontend && npm ci && npm run build)

ldflags="-s -w -X main.version=$VERSION -X github.com/zyno-io/sp2p/appcore.version=$VERSION"

mkdir -p bin
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

for arch in arm64 amd64; do
  echo "==> go build darwin/$arch"
  GOOS=darwin GOARCH="$arch" CGO_ENABLED=1 \
    MACOSX_DEPLOYMENT_TARGET="$MIN_MACOS" \
    CGO_CFLAGS="-mmacosx-version-min=$MIN_MACOS" \
    CGO_LDFLAGS="-mmacosx-version-min=$MIN_MACOS" \
    go build -tags production -trimpath -buildvcs=false -ldflags "$ldflags" \
    -o "$tmp/$APP_NAME-$arch" .
done

echo "==> lipo"
lipo -create -output "$tmp/$APP_NAME" "$tmp/$APP_NAME-amd64" "$tmp/$APP_NAME-arm64"

echo "==> assemble $BUNDLE"
rm -rf -- "$BUNDLE"
mkdir -p "$BUNDLE/Contents/MacOS" "$BUNDLE/Contents/Resources"
cp "$tmp/$APP_NAME" "$BUNDLE/Contents/MacOS/$APP_NAME"
cp build/darwin/icons.icns "$BUNDLE/Contents/Resources/icons.icns"
cp build/darwin/Info.plist "$BUNDLE/Contents/Info.plist"
# Patch the copy only; the source plist is hand-owned.
PB=/usr/libexec/PlistBuddy
"$PB" -c "Set :CFBundleShortVersionString $SHORT" "$BUNDLE/Contents/Info.plist"
"$PB" -c "Set :CFBundleVersion $BUILD_NUMBER" "$BUNDLE/Contents/Info.plist"
plutil -lint "$BUNDLE/Contents/Info.plist"

echo "==> sign (ad-hoc, hardened runtime)"
find "$BUNDLE" -exec /usr/bin/xattr -c {} +
codesign --force --sign - --options runtime \
  --entitlements build/darwin/entitlements.plist --timestamp=none "$BUNDLE"
codesign --verify --deep --strict "$BUNDLE"

echo "built $PWD/$BUNDLE ($VERSION, bundle $SHORT/$BUILD_NUMBER)"
