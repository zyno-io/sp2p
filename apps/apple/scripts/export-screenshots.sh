#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Exports the screenshot attachments from an .xcresult bundle into a folder of
# PNGs named <state>-<light|dark>.png.
#
#   apps/apple/scripts/export-screenshots.sh RESULT.xcresult OUT_DIR
#
# Uses `xcresulttool export attachments` (Xcode 16+), which writes the files
# plus a manifest.json mapping each exported file to its attachment name.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 RESULT.xcresult OUT_DIR" >&2
  exit 2
fi
RESULT="$1"
OUT="$2"

raw="$(mktemp -d)"
trap 'rm -rf "$raw"' EXIT
rm -rf "$OUT"
mkdir -p "$OUT"

xcrun xcresulttool export attachments --path "$RESULT" --output-path "$raw"

python3 -I - "$raw" "$OUT" <<'PY'
import json, os, shutil, sys

raw, out = sys.argv[1:3]
with open(os.path.join(raw, "manifest.json")) as f:
    manifest = json.load(f)

count = 0
for test in manifest:
    for att in test.get("attachments", []):
        name = att.get("suggestedHumanReadableName", "")
        exported = att.get("exportedFileName", "")
        # Xcode appends "_<index>_<UUID>.png" to the attachment name.
        base = name.rsplit("_", 2)[0] if name.count("_") >= 2 else name
        if not exported.endswith(".png") or not base:
            continue
        shutil.copyfile(os.path.join(raw, exported), os.path.join(out, base + ".png"))
        count += 1
print(f"Exported {count} screenshots to {out}")
if count == 0:
    sys.exit("no screenshot attachments found")
PY
