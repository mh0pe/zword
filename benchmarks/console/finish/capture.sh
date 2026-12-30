#!/usr/bin/env bash
# Requires DOLPHIN to be set to the tested EXI-capable build.
set -euo pipefail
fixtures=$(realpath "$1")
scratch=$(realpath "$2")
b=$(cd "$(dirname "$0")/.." && pwd)
n="$b/next/nintendo"
test -x "$DOLPHIN"
for k in gamecube wii; do
    image="$fixtures/ppc/$k.dol"
    private="$scratch/$k-private"
    timeout -k 5 480 xvfb-run -a -s '-screen 0 800x600x24 -nolisten tcp -noreset' \
        bash "$n/capture.sh" "$k" "$image" "$private"
    python3 "$n/verify.py" "$k" "$image" "$scratch/build/$k.mod" "$private" "$private/result.json"
    python3 "$b/finish/ppc/checkfields.py" "$k" "$image" "$private" >"$private/fields.json"
done
for task in registered temporary; do
    python3 "$n/$task.py" "$fixtures/ppc/wii.dol" "$scratch/wii-private" "$scratch/wii-recheck"
    cmp "$scratch/wii-recheck/$task.json" "$n/$task.json"
done
