#!/usr/bin/env bash
# Run from a clean, writable working copy of the configured Xbox fixture.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root="$PWD"
video="$here/../../closure/video"
xid="$here/../../gaps/xid"
archive=$(realpath "${1:?supply the pinned Win32 archive}")
digest=${2:-2ef2853f69c0eb8addbc8acf5df873d9c59bfa708288bed6226620eaa93e0b58}
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c - >&2
unzip -p "$archive" cxbxr-emu.dll | cmp - cx/cxbxr-emu.dll
cmp "$xid/settings.ini" cx/settings.ini
test -z "${DISPLAY:-}" && test ! -e inputs.jsonl || exit 1
test ! -e samples.csv
export CXBXR_XID_PORT1=1 CXBXR_NV2A_REUSE=1 TRACE_TIMERS=0
export RUN_SECONDS="${RUN_SECONDS:-135}"
old=3f64bcaafe1c3e744763fed4bae1fd5243798c91fee5f4d804f90a27ef36f32c
export CXBXR_XBOX_CLOCK=1
opts=()
if [[ $digest == "$old" ]]; then
  export CXBXR_XBOX_CLOCK=0
  opts+=(--slow-clock)
fi
mkdir -p display-driver
python3 "$video/egl_forward.py" "${EGL_HEADER:-/usr/include/EGL/egl.h}" >display-driver/exports.c
patch --silent --batch --fuzz=0 -o display-driver/adapter.c "$video/nv2a_display.c" "$here/display.patch"
cat display-driver/adapter.c display-driver/exports.c >display-driver/driver.c
cc -Wall -fPIC -O3 -shared display-driver/driver.c -ldl -lX11 -o display-driver/libEGL.so.1
export NATIVE_EGL="${NATIVE_EGL:-$(readlink -f /usr/lib/x86_64-linux-gnu/libEGL.so.1)}"
test -f "$NATIVE_EGL"
export HOME="$root/home" WINEPREFIX="$root/prefix" WINEARCH=win64
export PATH="$root/wine/bin:$PATH"
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d'
export WINEDEBUG=-all LP_NUM_THREADS=2 LIBGL_ALWAYS_SOFTWARE=1
mkdir -p "$HOME"
export DISPLAY="${XID_DISPLAY:-:99}"
Xvfb "$DISPLAY" -screen 0 1024x768x24 -nolisten tcp +extension GLX +render -noreset >xvfb.log 2>&1 &
xpid=$!
trap 'kill "$xpid" 2>/dev/null || true' EXIT
sleep 1
kill -0 "$xpid"
echo "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47  guest/default.xbe" | sha256sum -c - >&2
test -f guest/Neverball/no-audio
grep -Eq '^vsync[[:space:]]+0' guest/Neverball/neverballrc
unset XBOX_TRACE_DIR
sha256sum guest/default.xbe >image.sha256
python3 "$here/drive.py" samples.csv inputs.jsonl --limit "$((RUN_SECONDS - 1))" "${opts[@]}" &
pad=$!
trap 'kill "$pad" "$xpid" 2>/dev/null || true' EXIT
python3 "$video/observe.py" "$RUN_SECONDS" >samples.csv
sha256sum guest/default.xbe >>image.sha256
wait "$pad"
trap 'kill "$xpid" 2>/dev/null || true' EXIT
python3 "$here/verify.py" . "$archive" image.sha256 --digest "$digest"

