#!/usr/bin/env bash
# Usage: bash run_gc.sh /path/to/gamecube.dol /path/to/gamecube.graph /path/to/out
# Run in a private X11 display with software GL. The executable and
# data directory must correspond to the patched Dolphin build.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
image=$(realpath "$1")
graph=$(realpath "$2")
test "$(sha256sum "$image" | cut -d' ' -f1)" = ea9d0577523c1b476bcd3be98dcb4e1612c5d689e7617ecd27cd69cc042c2e30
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
SlotA = 255
SlotB = 255
EmulationSpeed = 1.0
[Display]
RenderWindowWidth = 640
RenderWindowHeight = 480
[DSP]
Backend = No Audio Output
Volume = 0
EOF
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
timeout -k 5 300 "${DOLPHIN:-dolphin-emu-nogui}" -p x11 -v OGL -u "$user" -e "$image"  >"$out/emulator.log" 2>&1 &
job=$!
trap 'kill "$job" 2>/dev/null || true; wait "$job" 2>/dev/null || true' EXIT
python3 -u "$here/traceplay.py" gamecube "$image" "$graph" "$socket"     "$out/gamecube.json" > "$out/steps.log" 2>&1 &
trace=$!
trap 'kill "$job" "$trace" 2>/dev/null || true; wait "$job" "$trace" 2>/dev/null || true' EXIT
python3 -u "$here/keys.py" "$out/frames" wait14 wait10 wait6 Return wait3 Down Return wait3 Right Return wait5 Right Return wait6 Right Right Right Down Return wait2 Down BackSpace wait2 Left Return wait2 s wait2
test -s "$out/gamecube.json"
wait "$trace"
