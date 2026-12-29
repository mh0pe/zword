#!/bin/bash
# Rebuild one linked C module using the checked-in console corpus recipe.
# Input paths must name the approved release and the merged binding list.
set -eu -o pipefail
here=$(cd "$(dirname "$0")" && pwd)
platform=$1
image=$(realpath "$2")
translator=$(realpath "$3")
prefix=$(realpath "$4")
private=$(realpath "$5")
mkdir -m 700 "$6"
cd "$6"
python3 - "$prefix" "$platform" "$private" "$image" "$here" <<'PY'
import json
from pathlib import Path
import sys

base, platform, private, image, here = sys.argv[1:]
sys.path.insert(0,here)
import verify
events, _, _, _ = verify.prepare(Path(image),Path(private),platform)
table = json.loads((Path(base)/"combined"/(platform+".json")).read_text())
verify.check(table["platform"] == platform and
             table["sha256"] == verify.IMAGE[platform], "bindings")
known = {(edge["site"],edge["target"],edge["kind"]) for edge in table["edges"]}
for site, target in sorted(set(verify.branches(events))):
    if (site,target,"jump") not in known:
        table["edges"].append(dict(site=site,target=target,kind="jump"))
Path("bindings.json").write_text(json.dumps(table))
PY
"$translator" "$platform" "$image" --entries "$prefix/build/$platform.pcs" \
    --bindings bindings.json --trace-sites --module-dir mod > graph.json
(
    cd mod
    export CC="${CC:-cc}"
    printf '%s\0' *.c | xargs -0 -n1 -P "${JOBS:-2}" sh -c \
        '"$CC" -std=c11 -O0 -ffp-contract=off -fPIC -c "$0" -o "$0.o"'
    "$CC" -shared -Wl,-z,defs ./*.o -lm -o guest.so
)
python3 "$here/verify.py" "$platform" "$image" mod "$private" "$platform-checks.json"
