#!/usr/bin/env bash
# Run from a clean, writable working copy of the configured Xbox fixture.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root="$PWD"
mkdir -p display-driver
python3 "$here/egl_forward.py" "${EGL_HEADER:-/usr/include/EGL/egl.h}" >display-driver/exports.c
cat "$here/nv2a_display.c" display-driver/exports.c >display-driver/driver.c
cc -Wall -fPIC -O2 -shared display-driver/driver.c -ldl -lX11 -o display-driver/libEGL.so.1
export NATIVE_EGL="${NATIVE_EGL:-$(readlink -f /usr/lib/x86_64-linux-gnu/libEGL.so.1)}"
test -f "$NATIVE_EGL"
export HOME="$root/home" WINEPREFIX="$root/prefix" WINEARCH=win64
export PATH="$root/wine/bin:$PATH"
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d'
export WINEDEBUG=-all LP_NUM_THREADS=2 LIBGL_ALWAYS_SOFTWARE=1
mkdir -p "$HOME"
if [[ -z "${DISPLAY:-}" ]]; then
  export DISPLAY=:89
  Xvfb "$DISPLAY" -screen 0 1024x768x24 -nolisten tcp +extension GLX +render -noreset >xvfb.log 2>&1 &
  xpid=$!
  trap 'kill "$xpid" 2>/dev/null || true' EXIT
  sleep 1
fi
echo "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47  guest/default.xbe" | sha256sum -c -
test -f guest/Neverball/no-audio
grep -Eq '^vsync[[:space:]]+0' guest/Neverball/neverballrc
unset XBOX_TRACE_DIR
python3 "$here/observe.py" "${RUN_SECONDS:-340}"
sha256sum guest/default.xbe
