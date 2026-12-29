#!/usr/bin/env bash
# Use a fresh writable working directory with the verified portable wine/
# and cx/ builds in summary.json, the pinned XBE at guest/default.xbe,
# and the matching extracted non-audio game data in guest/Neverball/.
# No external firmware. Start with an unused display number.
set -euo pipefail
root=$(pwd)
export PATH="$root/wine/bin:$PATH" WINEPREFIX="$root/prefix" WINEARCH=win64
export HOME="$root/home" DISPLAY=:87 LP_NUM_THREADS=2 LIBGL_ALWAYS_SOFTWARE=1
export WINEDEBUG='-all,err+all' WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d'
mkdir -p "$HOME"
test -f guest/Neverball/textures/mtrl/default
echo "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47  guest/default.xbe" | sha256sum -c -
Xvfb :87 -screen 0 1024x768x24 -nolisten tcp +extension GLX +render -noreset >xvfb.log 2>&1 &
xpid=$!
trap 'kill "$xpid" 2>/dev/null || true' EXIT
sleep 1
wineboot -u
wineserver -w
touch guest/Neverball/no-audio
# Cxbx switches the system type via the explicit /devkit argument.
cat >cx/settings.ini <<'EOF'
[gui]
ConsoleTypeToggle=2
[core]
Revision=11
LogLevel=1
LoggedModules=0xffffffff
LoggedModules=0xffffffff
LoggedModules=0xffffffff
LogPopupTestCase=false
[video]
VSync=false
EOF
xbe=$(winepath -w "$root/guest/default.xbe")
(cd cx; timeout -k 2 75 wine ./cxbxr-ldr.exe /load "$xbe" /devkit) >long.log 2>&1 || {
 code=$?
 echo "Exit $code"
 test "$code" -eq 124
}
cat guest/log.txt guest/stderr.txt
