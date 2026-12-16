#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Checks the nested app modules against the root module. Run from anywhere:
#   scripts/apps/check-modules.sh scripts/apps/bind apps/desktop
#
# For every module directory given:
#   1. its replace directives match the root's (a dependency's replaces are
#      ignored, so each app module repeats them; only its own replace of the
#      root module may differ),
#   2. its go directive equals the root's,
#   3. go mod tidy -diff is clean.
# For apps/desktop only:
#   4. @wailsio/runtime in the frontend equals the Wails version in go.mod,
#   5. non-test code imports only appcore from this repo,
#   6. the service layer (./internal/...) has no Wails dependency,
#   7. the frontend source has no console.* calls.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <module dir>..." >&2
  exit 2
fi

fail=0
err() { echo "check-modules: $*" >&2; fail=1; }

root_replaces="$(grep -h '^replace ' go.mod | sort)"
root_go="$(awk '$1 == "go" {print $2}' go.mod)"

for dir in "$@"; do
  mod="$dir/go.mod"
  [ -f "$mod" ] || { err "$mod not found"; continue; }
  echo "== $dir"

  mod_replaces="$(grep -h '^replace ' "$mod" | grep -v 'github.com/zyno-io/sp2p =>' | sort || true)"
  if [ "$root_replaces" != "$mod_replaces" ]; then
    err "$dir: replace directives differ from the root go.mod"
    diff <(echo "$root_replaces") <(echo "$mod_replaces") >&2 || true
  fi

  mod_go="$(awk '$1 == "go" {print $2}' "$mod")"
  if [ "$root_go" != "$mod_go" ]; then
    err "$dir: go directive $mod_go differs from the root's $root_go"
  fi

  if ! (cd "$dir" && go mod tidy -diff); then
    err "$dir: go mod tidy would change go.mod or go.sum"
  fi

  if [ "$dir" = "apps/desktop" ] || [ "$dir" = "./apps/desktop" ]; then
    wails="$(cd "$dir" && go list -m -f '{{.Version}}' github.com/wailsapp/wails/v3)"
    runtime="$(node -p "require('./$dir/frontend/package.json').dependencies['@wailsio/runtime']")"
    if [ "v$runtime" != "$wails" ]; then
      err "$dir: @wailsio/runtime $runtime does not equal the Wails module $wails (it must be exact)"
    fi

    # Each OS has its own file set (intake_darwin.go, platform_windows.go).
    # go list without -test excludes test imports.
    for goos in linux darwin windows; do
      bad="$(cd "$dir" && GOOS=$goos CGO_ENABLED=0 go list -e -f '{{.ImportPath}} {{join .Imports " "}}' ./... |
        awk '{for (i = 2; i <= NF; i++) if ($i ~ /^github.com\/zyno-io\/sp2p(\/|$)/ && $i != "github.com/zyno-io/sp2p/appcore" && $i !~ /^github.com\/zyno-io\/sp2p\/apps\/desktop(\/|$)/) print $1 " imports " $i}')"
      if [ -n "$bad" ]; then
        err "$dir ($goos): non-test code may import only appcore from this repo:"
        echo "$bad" >&2
      fi
      if (cd "$dir" && GOOS=$goos CGO_ENABLED=0 go list -deps ./internal/... | grep -q '^github.com/wailsapp/'); then
        err "$dir ($goos): ./internal/... must not depend on Wails (the service layer stays UI-free)"
      fi
    done

    if [ -d "$dir/frontend/src" ] && grep -rnE '\bconsole\.' "$dir/frontend/src" >&2; then
      err "$dir: console.* in frontend/src"
    fi
  fi
done

exit "$fail"
