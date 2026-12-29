#!/bin/bash
# Run inside a private Xvfb server. Only the standalone Dolphin instance is observed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
platform=$1
dol=$(realpath "$2")
bench=$(realpath "${4:-$here/../..}")
export PYTHONPATH="$bench/gameplay/dolphin${PYTHONPATH:+:$PYTHONPATH}"
mkdir -m 700 "$3"
out=$(cd "$3" && pwd)
user="$out/user"
mkdir -m 700 "$user" "$user/Config"
export XDG_RUNTIME_DIR="$user" LIBGL_ALWAYS_SOFTWARE=1 LP_NUM_THREADS=2
socket="$user/ppc.socket"
cat >"$user/Config/Dolphin.ini" <<EOF
[General]
GDBSocket = $socket
[Interface]
DebugModeEnabled = True
UsePanicHandlers = False
ConfirmStop = False
[Analytics]
Enabled = False
[Core]
CPUThread = False
CPUCore = 1
SIDevice0 = 6
EnableCheats = False
EmulationSpeed = 1.0
[Display]
RenderWindowWidth = 640
RenderWindowHeight = 480
[DSP]
Backend = No Audio Output
Volume = 0
EOF
if [ "$platform" = gamecube ]; then
    sed -i '/^SIDevice0/a SlotA = 255\nSlotB = 255' "$user/Config/Dolphin.ini"
elif [ "$platform" = wii ]; then
    for i in 1 2 3 4; do printf '[Wiimote%s]\nSource = 0\n' "$i"; done >"$user/Config/WiimoteNew.ini"
else
    exit 2
fi
cat >"$user/Config/GCPadNew.ini" <<'EOF'
[GCPad1]
Device = XInput2/0/Virtual core pointer
Buttons/A = Return
Buttons/B = BackSpace
Buttons/Start = s
D-Pad/Right = Right
D-Pad/Down = Down
D-Pad/Left = Left
D-Pad/Up = Up
EOF
sha256sum "$dol" >"$out/before"
export LD_LIBRARY_PATH="${DOLPHIN_LIBS:-${LD_LIBRARY_PATH:-}}"
"${DOLPHIN:-dolphin-emu-nogui}" -p x11 -v OGL -u "$user" -e "$dol" >"$out/emulator.log" 2>&1 &
job=$!
stop() {
    kill -TERM "$job" 2>/dev/null || true
    for _ in {1..30}; do
        kill -0 "$job" 2>/dev/null || break
        sleep .1
    done
    kill -KILL "$job" 2>/dev/null || true
    wait "$job" 2>/dev/null || true
}
trap stop EXIT
python3 -u "$here/capture.py" "$platform" "$dol" "$out"
sha256sum -c "$out/before"
