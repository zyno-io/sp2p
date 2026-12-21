#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Developer ID signs and notarizes SP2P.app, builds the DMG from it, then signs
# and notarizes the DMG. Uses the same rcodesign approach and secrets as the CLI
# release (scripts/sign-macos.sh, scripts/notarize-macos.sh); the secrets come
# from the GitHub `release` environment.
#
#   scripts/sign-notarize-macos.sh [APP_PATH [OUT_DMG]]
#
# Needs rcodesign on PATH and these variables (exits 0 without signing if
# APPLE_CERTIFICATE_P12 is empty, so local runs and unsigned builds are safe):
#   APPLE_CERTIFICATE_P12        base64 .p12 (Developer ID Application)
#   APPLE_CERTIFICATE_PASSWORD   its password
#   APP_STORE_CONNECT_API_KEY    base64 JSON {issuer_id, key_id, private_key}
#
# The app gets the hardened runtime and no entitlements (build/darwin/
# entitlements.plist is empty: not sandboxed, no JIT), as in build-macos.sh.
# Both the app and the DMG are stapled: the DMG so the first open works
# offline, the app so it still passes Gatekeeper after being dragged out.
set -euo pipefail

abs() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$PWD" "$1" ;; esac; }
[ $# -ge 1 ] && APP="$(abs "$1")"
[ $# -ge 2 ] && OUT="$(abs "$2")"

cd "$(dirname "$0")/.."
APP="${APP:-bin/SP2P.app}"
OUT="${OUT:-bin/sp2p-desktop_darwin_universal.dmg}"

if [ -z "${APPLE_CERTIFICATE_P12:-}" ]; then
  echo "Skipping macOS signing: APPLE_CERTIFICATE_P12 not set"
  exit 0
fi
for v in APPLE_CERTIFICATE_PASSWORD APP_STORE_CONNECT_API_KEY; do
  [ -n "${!v:-}" ] || { echo "::error::$v is required when APPLE_CERTIFICATE_P12 is set" >&2; exit 1; }
done
[ -d "$APP" ] || { echo "app bundle not found: $APP" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
chmod 700 "$work"

printf '%s' "$APPLE_CERTIFICATE_P12" | base64 -d > "$work/cert.p12"
printf '%s' "$APPLE_CERTIFICATE_PASSWORD" > "$work/cert-password"
printf '%s' "$APP_STORE_CONNECT_API_KEY" | base64 -d > "$work/api-key-raw.json"
jq -r '.private_key' "$work/api-key-raw.json" > "$work/api-key.p8"
rcodesign encode-app-store-connect-api-key \
  "$(jq -r '.issuer_id' "$work/api-key-raw.json")" \
  "$(jq -r '.key_id' "$work/api-key-raw.json")" \
  "$work/api-key.p8" \
  -o "$work/app-store-connect-key.json"
rm -f "$work/api-key-raw.json" "$work/api-key.p8"

sign() {
  rcodesign sign --p12-file "$work/cert.p12" --p12-password-file "$work/cert-password" "$@"
}
notarize() {
  rcodesign notary-submit --api-key-file "$work/app-store-connect-key.json" --wait --staple "$1"
}

echo "==> sign the app (Developer ID, hardened runtime)"
find "$APP" -exec /usr/bin/xattr -c {} +
sign --code-signature-flags runtime "$APP"
codesign --verify --deep --strict "$APP"

echo "==> notarize and staple the app"
notarize "$APP"
xcrun stapler validate "$APP"

echo "==> DMG"
scripts/make-dmg.sh "$APP" "$OUT"

echo "==> sign, notarize and staple the DMG"
sign "$OUT"
notarize "$OUT"
xcrun stapler validate "$OUT"
spctl --assess --type open --context context:primary-signature --verbose "$OUT"
spctl --assess --type execute --verbose "$APP"
echo "signed and notarized $OUT"
