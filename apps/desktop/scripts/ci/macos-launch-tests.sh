#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# S1 macOS launch tests (gate G2/G3/G4): cold and warm sp2p:// delivery,
# Open-With with two files giving one send, direct-exec single instance.
# Assertions are hard; screenshots are best effort.
#
# CI only: it launchctl-sets env vars and the caller registers the installed
# app with LaunchServices. Refuses to run elsewhere unless SP2P_ALLOW_LOCAL=1
# (then it registers sp2p:// on this Mac, so unregister the app afterwards).
#
# Inputs (env):
#   APP         installed SP2P.app (already registered with lsregister)
#   SERVER_URL  running sp2p-server, e.g. http://127.0.0.1:12345
#   CLI         sp2p CLI (default <repo>/bin/sp2p)
#   HELPER      compiled mac-helper (for screenshots)
#   WORK        scratch dir (default: a new temp dir)
#   SHOTS_DIR   screenshot output (default apps/desktop/native-screenshots/macos)
#
# The test hook reports only session IDs, counts and statuses; this script
# never prints share codes or links.
# shellcheck disable=SC2016 # jq filters use $vars on purpose
set -euo pipefail

if [ -z "${CI:-}" ] && [ "${SP2P_ALLOW_LOCAL:-}" != "1" ]; then
  echo "refusing to run outside CI (set SP2P_ALLOW_LOCAL=1 to override)" >&2
  exit 2
fi

DESKTOP="$(cd "$(dirname "$0")/../.." && pwd)"
: "${APP:?APP is required}"
: "${SERVER_URL:?SERVER_URL is required}"
APP="$(cd "$APP" && pwd)"
EXE="$APP/Contents/MacOS/sp2p-desktop"
CLI="${CLI:-$DESKTOP/../../bin/sp2p}"
export HELPER="${HELPER:-${RUNNER_TEMP:-/tmp}/mac-helper}"
export SHOTS_DIR="${SHOTS_DIR:-$DESKTOP/native-screenshots/macos}"
WORK="${WORK:-$(mktemp -d)}"
mkdir -p "$WORK" "$SHOTS_DIR"
REPORT="$WORK/launch.jsonl"
HOSTPORT="${SERVER_URL#http://}"
LSREGISTER=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister

for need in "$EXE" "$CLI"; do
  [ -x "$need" ] || { echo "missing executable: $need" >&2; exit 2; }
done
if pgrep -x sp2p-desktop >/dev/null; then
  echo "sp2p-desktop is already running; refusing to start" >&2
  exit 2
fi

SENDER_PIDS=()
RESULTS=()

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
  local rc=$?
  set +e
  pkill -x sp2p-desktop 2>/dev/null
  for p in "${SENDER_PIDS[@]:-}"; do
    [ -n "$p" ] && kill "$p" 2>/dev/null
  done
  launchctl unsetenv SP2P_SERVER
  launchctl unsetenv SP2P_DESKTOP_TEST_REPORT
  launchctl unsetenv SP2P_DESKTOP_NO_UPDATE
  "$LSREGISTER" -u "$APP" >/dev/null 2>&1
  osascript -e 'tell application "System Events" to tell appearance preferences to set dark mode to false' >/dev/null 2>&1 || true
  if [ "$rc" -ne 0 ] && [ -s "$REPORT" ]; then
    echo "--- launch report (session IDs and statuses only) ---" >&2
    cat "$REPORT" >&2
  fi
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo "### macOS launch tests"
      echo
      for r in "${RESULTS[@]:-}"; do [ -n "$r" ] && echo "- ✓ $r"; done
      if [ "$rc" -ne 0 ]; then echo "- ✗ failed (exit $rc), see the job log"; fi
      echo
    } >>"$GITHUB_STEP_SUMMARY"
  fi
  exit "$rc"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}
pass() {
  echo "ok: $*"
  RESULTS+=("$*")
}

# wait_report DESC SECS JQ_FILTER [JQ_ARGS...]: poll until the filter, applied
# to the slurped report array, is truthy.
wait_report() {
  local desc="$1" secs="$2" filter="$3" i
  shift 3
  for ((i = 0; i < secs * 5; i++)); do
    if [ -s "$REPORT" ] && jq -se "$@" "$filter" "$REPORT" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  fail "timed out after ${secs}s waiting for: $desc"
}

# assert_report DESC JQ_FILTER [JQ_ARGS...]: the filter must be truthy now.
assert_report() {
  local desc="$1" filter="$2"
  shift 2
  jq -se "$@" "$filter" "$REPORT" >/dev/null 2>&1 || fail "$desc"
}

proc_count() { pgrep -x sp2p-desktop | wc -l | tr -d ' '; }

stop_app() {
  pkill -x sp2p-desktop 2>/dev/null || true
  local i
  for ((i = 0; i < 100; i++)); do
    [ "$(proc_count)" = "0" ] && return 0
    sleep 0.1
  done
  pkill -9 -x sp2p-desktop 2>/dev/null || true
  sleep 1
  [ "$(proc_count)" = "0" ] || fail "could not stop sp2p-desktop"
}

reset_report() { : >"$REPORT"; }

main_pid() { pgrep -x sp2p-desktop | head -n1; }

capture() {
  "$DESKTOP/scripts/ci/capture-macos.sh" "$1" "$(main_pid)" ||
    echo "warning: capture $1 failed (non-fatal)" >&2
}

# start_sender LABEL: starts a CLI sender in the background and sets
# SENDER_CODE (never printed) and SESSION (safe to print).
SENDER_CODE=""
SESSION=""
start_sender() {
  local label="$1" file="$WORK/payload-$1.bin" out="$WORK/sender-$1.out" i code=""
  head -c 1048576 /dev/urandom >"$file"
  "$CLI" send -format json -server "$SERVER_URL" "$file" >"$out" 2>&1 &
  SENDER_PIDS+=("$!")
  for ((i = 0; i < 150; i++)); do
    code="$(jq -Rr 'fromjson? | select(type == "object" and .event == "session") | .code' "$out" 2>/dev/null | head -n1 || true)"
    [ -n "$code" ] && break
    sleep 0.2
  done
  [ -n "$code" ] || fail "sender $label printed no session event"
  SENDER_CODE="$code"
  SESSION="${code%%-*}"
  # Wait until the sender's preview is served, so the app's first fetch finds it.
  for ((i = 0; i < 25; i++)); do
    [ "$(curl -s -o /dev/null -w '%{http_code}' "$SERVER_URL/api/file-info/$SESSION" || true)" = "200" ] && break
    sleep 0.2
  done
  [ "$(curl -s -o /dev/null -w '%{http_code}' "$SERVER_URL/api/file-info/$SESSION" || true)" = "200" ] ||
    fail "sender $label's preview was not served at /api/file-info within 5s"
  echo "sender $label session: $SESSION"
}

printf 'one\n' >"$WORK/f1.txt"
printf 'two\n' >"$WORK/f2.txt"

launchctl setenv SP2P_SERVER "$SERVER_URL"
launchctl setenv SP2P_DESKTOP_TEST_REPORT "$REPORT"
launchctl setenv SP2P_DESKTOP_NO_UPDATE 1 # the in-app updater must not run in tests

echo "== a. cold launch, idle"
reset_report
open -a "$APP"
wait_report "start + frontend_ready" 60 'any(.[]; .event == "start") and any(.[]; .event == "frontend_ready")'
[ "$(proc_count)" = "1" ] || fail "expected one process after launch, got $(proc_count)"
capture 01-idle
stop_app
pass "cold launch reaches frontend_ready"

echo "== b. cold sp2p:// URL (A)"
reset_report
start_sender A
SESSION_A="$SESSION"
open "sp2p://$HOSTPORT/r#$SENDER_CODE"
wait_report "link A delivered with a preview" 60 \
  'any(.[]; .event == "link" and .sessionId == $s and .status == "ready")' \
  --arg s "$SESSION_A"
wait_report "frontend_ready" 60 'any(.[]; .event == "frontend_ready")'
capture 02-receive-url-cold
pass "cold sp2p:// delivered session $SESSION_A intact (fragment survived)"

echo "== c. warm Open-With, two files"
open -a "$APP" "$WORK/f1.txt" "$WORK/f2.txt"
wait_report "apple_event_file intent" 30 'any(.[]; .event == "intent" and .source == "apple_event_file")'
wait_report "one send with 2 items, waiting" 30 'any(.[]; .event == "send" and .status == "waiting" and .items == 2)'
sleep 2 # a split delivery would show up as a second send by now
assert_report "Open-With produced more than one send, or a send with items != 2" \
  '([.[] | select(.event == "send") | .id] | unique | length) == 1 and all(.[] | select(.event == "send"); .items == 2)'
[ "$(proc_count)" = "1" ] || fail "expected one process after Open-With, got $(proc_count)"
capture 03-send-open-with
pass "Open-With with 2 files gave one send, one process"

echo "== d. warm sp2p:// URL (B)"
start_sender B
SESSION_B="$SESSION"
open "sp2p://$HOSTPORT/r#$SENDER_CODE"
wait_report "link B delivered with a preview" 60 \
  'any(.[]; .event == "link" and .sessionId == $s and .status == "ready")' \
  --arg s "$SESSION_B"
[ "$(proc_count)" = "1" ] || fail "expected one process after warm URL, got $(proc_count)"
pass "warm sp2p:// delivered session $SESSION_B, still one process"

echo "== e. direct-exec second instance (C)"
MAIN="$(main_pid)"
start_sender C
SESSION_C="$SESSION"
SP2P_SERVER="$SERVER_URL" SP2P_DESKTOP_TEST_REPORT="$REPORT" SP2P_DESKTOP_NO_UPDATE=1 \
  "$EXE" "sp2p://$HOSTPORT/r#$SENDER_CODE" >/dev/null 2>&1 &
SECOND=$!
exited=0
for ((i = 0; i < 100; i++)); do
  if ! kill -0 "$SECOND" 2>/dev/null; then
    exited=1
    break
  fi
  sleep 0.1
done
if [ "$exited" -ne 1 ]; then
  kill "$SECOND" 2>/dev/null || true
  fail "second instance did not exit within 10s"
fi
second_rc=0
wait "$SECOND" || second_rc=$?
[ "$second_rc" -eq 0 ] || fail "second instance exited with $second_rc"
wait_report "link C forwarded to the first instance, with a preview" 30 \
  'any(.[]; .event == "link" and .sessionId == $s and .pid == $pid and .status == "ready")' \
  --arg s "$SESSION_C" --argjson pid "$MAIN"
wait_report "second_instance intent" 30 \
  'any(.[]; .event == "intent" and .source == "second_instance" and .pid == $pid and .links >= 1)' \
  --argjson pid "$MAIN"
[ "$(proc_count)" = "1" ] || fail "expected one process after second instance, got $(proc_count)"
[ "$(main_pid)" = "$MAIN" ] || fail "the first instance was replaced"
capture 04-cards
pass "direct-exec second instance forwarded session $SESSION_C and exited 0"

echo "== f. dark mode capture (optional)"
if osascript -e 'tell application "System Events" to tell appearance preferences to set dark mode to true' >/dev/null 2>&1; then
  sleep 2
  capture 05-dark
  osascript -e 'tell application "System Events" to tell appearance preferences to set dark mode to false' >/dev/null 2>&1 || true
else
  echo "warning: could not toggle dark mode (non-fatal)" >&2
fi

echo "== g. cold Open-With"
stop_app
reset_report
open -a "$APP" "$WORK/f1.txt"
wait_report "cold apple_event_file intent" 60 'any(.[]; .event == "intent" and .source == "apple_event_file")'
stop_app
pass "cold Open-With delivered the file intent"

echo "launch tests passed"
