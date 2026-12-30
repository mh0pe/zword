#!/usr/bin/env bash
# From the repository root with the pinned releases and an empty scratch directory.
set -euo pipefail
fixtures=$(realpath "$1")
mkdir -p "$2"
scratch=$(realpath "$2")
level=$(realpath "$3")
device=$(realpath "$4")
b="$PWD/benchmarks/console"
n="$b/next"
d="$b/finish"
export PYTHONPATH="$b:$b/gameplay:$b/closure"
python3 "$b/bindings/verify_results.py"
python3 "$b/bindings/ps2/test_ps2.py"
python3 "$n/verify_results.py"
z="$PWD/target/debug/zword-console"
cargo build --locked --bin zword-console
cargo test --locked --bin zword-console
for t in binding_test module_test conformance closure/link_test; do
    python3 "$b/$t.py" "$z"
done
python3 "$d/rebuild.py" merge "$scratch/combined"
python3 "$b/corpus.py" "$z" "$fixtures" "$scratch/build" -j 4 \
    --supplemental "$scratch/combined/supplemental.json" --bindings "$scratch/combined" --trace-sites
python3 "$b/services.py" "$fixtures" "$scratch/build" "$scratch/control" --budget 65536
python3 "$b/services.py" "$fixtures" "$scratch/build" "$scratch/startup" --budget 65536 --startup
python3 "$b/closure/late.py" "$z" "$fixtures" "$scratch/build" >"$scratch/late.json"
python3 "$b/gaps/boot.py" "$z" "$fixtures" "$scratch/build" >"$scratch/boot.json"
python3 "$d/rebuild.py" check "$fixtures" "$scratch/build" "$scratch/control" \
    "$scratch/startup" "$scratch/late.json" "$scratch/report"
cmp "$d/checks.json" "$scratch/report/checks.json"
cmp "$d/late.json" "$scratch/late.json"
cmp "$d/sites.csv" "$scratch/report/sites.csv"
python3 "$d/inventory.py" | cmp - "$d/remaining.csv"
xbe="$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe"
python3 "$n/xbox/check_slices.py" "$xbe" "$scratch/build" --expanded
python3 "$b/bindings/imports/check.py" "$xbe" "$scratch/build/xbox.graph" "$scratch/build/xbox.mod" | cmp - "$b/bindings/imports/receipt.json"
python3 "$n/xbox/render_probe.py" "$xbe" "$scratch/build/xbox.mod" "$scratch/render.json"
cmp "$b/bindings/render.json" "$scratch/render.json"
python3 "$b/power.py" --bin "$z" --cache "$fixtures/ppc" --linked >"$scratch/power.log"
python3 "$b/ps2.py" "$z" "$fixtures/ps2" --linked >"$scratch/ps2.log"
python3 "$b/xbox.py" "$z" "$fixtures/xbox" --linked >"$scratch/xbox.log"
python3 "$n/source_checks.py" "$scratch/power.log" "$scratch/ps2.log" "$scratch/xbox.log" | cmp - "$d/source-checks.json"
python3 "$d/test_finish.py"
for k in gamecube wii; do
    python3 "$d/ppc/recover.py" "$k" "$fixtures/ppc/$k.dol" "$scratch/ppc"
    cmp "$scratch/ppc/$k-checks.json" "$d/ppc/$k-checks.json"
    cmp "$scratch/ppc/$k.json" "$d/ppc/$k.json"
done
q="$scratch/build"
for k in low high driver audio; do
    script=$k
    if test "$k" = low; then script=examine; fi
    python3 "$d/$k/$script.py" "$xbe" "$q" "$scratch/$k"
    for f in "$d/$k"/*.json; do cmp "$f" "$scratch/$k/$(basename "$f")"; done
done
cmp "$b/bindings/boot.json" "$scratch/boot.json"
python3 "$d/dolphin_steps.py" "$fixtures" "$q" | cmp - "$d/dolphin-steps.json"
elf="$fixtures/ps2/source/demos/bin/dungeon_game.elf"
python3 "$b/bindings/ps2/audit.py" "$elf" "$q/ps2.mod" --console "$b" | cmp - "$b/bindings/ps2/audit.json"
cc -std=c11 -O2 -I "$q/xbox.mod" "$b/test_xbox_services.c" -lm -o "$scratch/drive-test"
"$scratch/drive-test"
printf '0x807d4\n0xd7db0\n' >"$scratch/drive.pcs"
printf '{"version":1,"platform":"xbox","sha256":"%s","edges":[]}\n' \
    "$(sha256sum "$xbe" | cut -d' ' -f1)" >"$scratch/drive.json"
"$z" --trace-sites xbox "$xbe" --bindings "$scratch/drive.json" --entries "$scratch/drive.pcs" \
    --module-dir "$scratch/drive.mod" >"$scratch/drive.graph"
(
    cd "$scratch/drive.mod"
    cc -std=c11 -O0 -ffp-contract=off -fPIC -c ./*.c
    cc -shared -Wl,-z,defs ./*.o -lm -o guest.so
)
python3 "$d/drive.py" "$xbe" "$scratch/drive.mod" | cmp - "$d/drive-result.json"
python3 "$n/xbox/reference.py" "$device" "$xbe" "$level" "$scratch/trace"
python3 "$n/xbox/play.py" "$xbe" "$level" "$q/xbox.mod" "$device" "$scratch/trace" "$scratch/play.json"
python3 "$n/xbox/tune.py" "$xbe" "$level" "$q/xbox.mod" "$device" "$scratch/trace" "$scratch/tuning"
ZWORD_FINISH_RUN="$scratch" python3 "$d/test_finish.py"
