#!/usr/bin/env bash
# The working directory must be a private, preconfigured copy of the fixture.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
test -z "${DISPLAY:-}" || { echo 'Use an isolated Xvfb display' >&2; exit 1; }
test ! -e inputs.jsonl
cmp "$here/settings.ini" cx/settings.ini
export CXBXR_XID_PORT1=1 TRACE_TIMERS=0 RUN_SECONDS="${RUN_SECONDS:-355}"
export DISPLAY="${XID_DISPLAY:-:98}"
Xvfb "$DISPLAY" -screen 0 1024x768x24 -nolisten tcp +extension GLX +render -noreset >xvfb.log 2>&1 &
server=$!
pad=
cleanup(){
    if [[ -n "$pad" ]]; then kill "$pad" 2>/dev/null || true; fi
    kill "$server" 2>/dev/null || true
}
trap cleanup EXIT
sleep 1
kill -0 "$server"
sha256sum guest/default.xbe >image.sha256
python3 "$here/drive.py" samples.csv inputs.jsonl --limit "$RUN_SECONDS" &
pad=$!
bash "$here/../../closure/video/replay.sh" >samples.csv
sha256sum guest/default.xbe >>image.sha256
wait "$pad"
pad=
python3 "$here/receipt.py" . "$1" "$2" image.sha256
