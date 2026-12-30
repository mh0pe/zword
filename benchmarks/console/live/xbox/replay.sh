#!/usr/bin/env bash
# Reproduce all Xbox evidence using an expanded generated module.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fixtures=$(realpath "$1")
build=$(realpath "$2")
out=$(realpath -m "$3")
mkdir "$out"
xbe="$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe"
cc -std=c11 -O2 -I "$build/xbox.mod" "$here/../../test_xbox_services.c" -lm -o "$out/test-services"
"$out/test-services"
python3 -B "$here/imports.py" "$xbe" "$build" >"$out/imports.json"
python3 -B "$here/guards.py" "$xbe" "$build" >"$out/guards.json"
python3 -B "$here/paths.py" "$xbe" "$build" >"$out/paths.json"
python3 -B "$here/providers.py" "$xbe" "$build" "$out"
python3 -B "$here/check.py" "$xbe" "$build" "$out"
python3 -B "$here/../verify_graph.py" xbox "$fixtures" "$build" >"$out/graph.json"
python3 -B "$here/lifetime.py" "$xbe" "$build" >"$out/lifetime.json"
python3 -B "$here/flush.py" "$xbe" "$build" >"$out/flush.json"
for name in lifetime flush imports guards paths providers observations xbox trials graph; do
    cmp "$here/$name.json" "$out/$name.json"
done
