#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Appends a table of captured states to $GITHUB_STEP_SUMMARY (or stdout when
# unset): one row per expected name, marked present or missing.
#
#   ARTIFACT_URL=... scripts/ci/screenshot-summary.sh TITLE DIR NAME...
#
# DIR holds NAME.png files. ARTIFACT_URL (the upload step's artifact-url
# output) is linked when set.
set -euo pipefail

if [ "$#" -lt 3 ]; then
  echo "usage: $0 TITLE DIR NAME..." >&2
  exit 2
fi
TITLE="$1"
DIR="$2"
shift 2

out="${GITHUB_STEP_SUMMARY:-/dev/stdout}"
{
  echo "### $TITLE"
  echo
  if [ -n "${ARTIFACT_URL:-}" ]; then
    echo "Screenshots: [download the artifact](${ARTIFACT_URL})"
    echo
  fi
  echo "| State | Captured |"
  echo "|---|---|"
  for name in "$@"; do
    if [ -s "$DIR/$name.png" ]; then
      echo "| $name | ✓ |"
    else
      echo "| $name | ✗ |"
    fi
  done
  echo
} >>"$out"
