#!/usr/bin/env bash
# A separate, writable copy of the non-audio fixture is required per run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
console="$here/../../.."
archive=$(realpath "${1:?Supply the USB-enabled clock archive}")
digest=2ef2853f69c0eb8addbc8acf5df873d9c59bfa708288bed6226620eaa93e0b58
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c - >&2
unzip -p "$archive" cxbxr-emu.dll | cmp - cx/cxbxr-emu.dll
cmp "$console/gaps/xid/settings.ini" cx/settings.ini
test -z "${DISPLAY:-}"
for entry in inputs.jsonl samples.csv slots.json image.sha256 display-results display-driver; do
  test ! -e "$entry" || { echo "Use a new fixture for each run" >&2; exit 1; }
done
echo '10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47  guest/default.xbe' | sha256sum -c - >&2
test -f guest/Neverball/no-audio
grep -Eq '^vsync[[:space:]]+0' guest/Neverball/neverballrc
bash "$here/build.sh" >&2
export NATIVE_EGL="${NATIVE_EGL:-$(readlink -f /usr/lib/x86_64-linux-gnu/libEGL.so.1)}"
test -f "$NATIVE_EGL"
export __EGL_VENDOR_LIBRARY_FILENAMES="$PWD/display-driver/nvidia.json"
unset LIBGL_ALWAYS_SOFTWARE XBOX_TRACE_DIR
export WINEARCH=wow64 WINEPREFIX="$PWD/wowprefix" HOME="$PWD/home"
export PATH="$PWD/wine/bin:$PATH" WINEDEBUG="${WINEDEBUG:--all}"
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d'
export CXBXR_XID_PORT1=1 CXBXR_NV2A_REUSE=1 TRACE_TIMERS=0 CXBXR_XBOX_CLOCK=1
export DISPLAY="${XID_DISPLAY:-:89}"
seconds=${RUN_SECONDS:-112}
mkdir -p "$HOME"
Xvfb "$DISPLAY" -screen 0 1024x768x24 -nolisten tcp +extension GLX +render -noreset >xvfb.log 2>&1 &
xpid=$!
trap 'kill "$xpid" 2>/dev/null || true' EXIT
sleep 1
kill -0 "$xpid"
sha256sum guest/default.xbe >image.sha256
python3 "$console/next/render/drive.py" samples.csv inputs.jsonl --limit "$((seconds - 1))" &
pad=$!
python3 "$here/slots.py" "$seconds" >slots.json &
watcher=$!
trap 'kill "$watcher" "$pad" "$xpid" 2>/dev/null || true' EXIT
python3 "$console/closure/video/observe.py" "$seconds" >samples.csv
sha256sum guest/default.xbe >>image.sha256
wait "$pad"
wait "$watcher"
trap 'kill "$xpid" 2>/dev/null || true' EXIT
python3 "$here/verify_gpu.py" . "$archive"
