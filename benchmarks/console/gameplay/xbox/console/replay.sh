#!/usr/bin/env bash
# Use a fresh writable working directory with the verified portable wine/
# and cx/ builds in summary.json, the pinned XBE at guest/default.xbe,
# and the matching extracted non-audio game data in guest/Neverball/.
# No external firmware. Start with an unused display number.
set -euo pipefail
root=$(pwd)
export PATH="$root/wine/bin:$PATH" WINEPREFIX="$root/prefix" WINEARCH=win64
script_dir=$(cd "$(dirname "$0")" && pwd)
export HOME="$root/home" DISPLAY=:87 LP_NUM_THREADS=4 LIBGL_ALWAYS_SOFTWARE=1
export WINEDEBUG='-all' WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d'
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
# Use this only in a fresh copy, with no existing save data.
mkdir -p guest/Neverball/Replays
cp guest/Neverball/gui/demo{1,2}.nbr guest/Neverball/Replays/
sed -i -E '/^(vsync|background|mipmap)[[:space:]]/s/[[:digit:]]+$/0/; /^textures[[:space:]]/s/[[:digit:]]+$/2/' guest/Neverball/neverballrc
cat >cx/settings.ini <<'EOF'
[gui]
ConsoleTypeToggle=2
[core]
Revision=11
FlagsLLE=0
LogLevel=3
LoggedModules=0xffffffff
LoggedModules=0xffffffff
LoggedModules=0xffffffff
LogPopupTestCase=false
[video]
VSync=false

[hack]
UseAllCores=true
[input-port-0]
Type=0
DeviceName=DInput/0/KeyboardMouse
ProfileName="Keyboard"
TopSlot=-1
BottomSlot=-1
[input-profile-0]
Type=0
ProfileName="Keyboard"
DeviceName=DInput/0/KeyboardMouse
D Pad Up=UP
D Pad Down=DOWN
D Pad Left=LEFT
D Pad Right=RIGHT
Start=RETURN
Back=BACK
L Thumb=1
R Thumb=2
A=A
B=B
X=X
Y=Y
Black=K
White=W
L Trigger=L
R Trigger=R
Left Axis X+=D
Left Axis X-=S
Left Axis Y+=I
Left Axis Y-=J
Right Axis X+=F
Right Axis X-=H
Right Axis Y+=M
Right Axis Y-=N
Motor=
EOF

# TRACE can be branches or timers. GDB must support x86 hardware breakpoints.
export TRACE="${TRACE:-branches}"
dir="${TRACE}-evidence"
test ! -e "$dir"
mkdir "$dir"
python3 "$script_dir/guest_watch.py" "$dir" "${SECONDS_TO_RUN:-400}" >"$dir/samples.csv"
cat guest/log.txt guest/stderr.txt
grep -hE '^(XBE|TICK)' "$dir"/*.log > "$dir/observations.txt" || true
sha256sum guest/default.xbe
