#!/usr/bin/env bash
# Use an isolated X11 display (e.g. xvfb-run -a), a fresh output directory
# and the service-only corpus to select the guest breakpoints.
set -euo pipefail
if [ "$#" -ne 5 ]; then
    echo "Usage: bash dolphin.sh gamecube|wii interpreter|jit FIXTURES BOUND OUTPUT" >&2
    exit 2
fi
platform=$1
case "$platform" in
    gamecube|wii) ;;
    *) exit 2 ;;
esac
options=()
case "$2" in
    interpreter) core=0; speed=0.0 ;;
    jit)
        core=1; speed=1.0
        if [ "$platform" = gamecube ]; then
            options=(-C Dolphin.Core.SlotA=255 -C Dolphin.Core.SlotB=255)
        fi ;;
    *) exit 2 ;;
esac
here=$(cd "$(dirname "$0")" && pwd)
image=$3/ppc/$platform.dol
graph=$4/$platform.graph
test -s "$graph"
python3 - "$image" "$here/observed/$platform.json" <<'PY'
import hashlib, json, sys
from pathlib import Path
if hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest() != json.loads(Path(sys.argv[2]).read_text())["sha256"]:
    raise SystemExit("wrong DOL for the selected platform")
PY
mkdir -m 700 "$5"
out=$(cd "$5" && pwd)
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
[Core]
CPUThread = False
CPUCore = $core
SIDevice0 = 6
EmulationSpeed = $speed
[DSP]
Backend = No Audio Output
Volume = 0
EOF
cat >"$user/Config/GCPadNew.ini" <<'EOF'
[GCPad1]
Device = XInput2/0/Virtual core pointer
Buttons/A = a
Buttons/B = b
Buttons/Start = Return
D-Pad/Right = Right
D-Pad/Down = Down
EOF
deadline=180
if [ "${TRACE_MODE:-}" = gameplay ]; then
    deadline=440
    cat >"$user/Config/GCPadNew.ini" <<'EOF'
[GCPad1]
Device = XInput2/0/Virtual core pointer
Buttons/A = Return
Buttons/B = space
Buttons/Start = Escape
D-Pad/Right = Right
D-Pad/Left = Left
D-Pad/Down = Down
D-Pad/Up = Up
EOF
    if [ "$platform" = wii ]; then
        for i in 1 2 3 4; do
            printf '[Wiimote%s]\nSource = 0\n' "$i"
        done >"$user/Config/WiimoteNew.ini"
    fi
fi
timeout -k 5 "$deadline" "${DOLPHIN:-dolphin-emu-nogui}" -p x11 -v OGL -u "$user" \
    "${options[@]}" -e "$image" >"$out/emulator.log" 2>&1 &
job=$!
if [ "${TRACE_MODE:-}" = gameplay ] && [ "$platform" = wii ]; then
    python3 "$here/../gameplay/wii_input.py" "$out" >"$out/pad.log" 2>&1 &
    pad=$!
fi
trap 'kill "$job" 2>/dev/null || true; wait "$job" 2>/dev/null || true' EXIT
python3 -u "$here/dolphin_trace.py" "$platform" "$image" "$graph" "$socket" \
    "$out/$platform.json" ${TRACE_MODE:+--gameplay} | tee "$out/steps.log"
if [ -n "${pad:-}" ]; then wait "$pad"; fi
test -s "$out/$platform.json"
