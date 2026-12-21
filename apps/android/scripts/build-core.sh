#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Builds the gomobile AAR (scripts/apps/build-aar.sh) and copies it to
# apps/android/core/libs/appcore.aar, where :core picks it up.
#
#   apps/android/scripts/build-core.sh [VERSION]
#
# Needs ANDROID_HOME (or ANDROID_SDK_ROOT) with an NDK, a JDK and Go.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
DEST="$HERE/../core/libs/appcore.aar"

"$ROOT/scripts/apps/build-aar.sh" "$@"

mkdir -p "$(dirname "$DEST")"
cp "$ROOT/build/apps/appcore.aar" "$DEST"
echo "Copied to apps/android/core/libs/appcore.aar"
