# Xbox callback objects

Use the original [Neverball XBE](../../README.md), the [previous module build](../../next/README.md), Python 3.10 or later, a C11 compiler, Unicorn 2.1.4, Capstone 5.0.9, Pillow and FontTools 4.69.1. Run from the repository root with absolute paths for the fixture directory and previous build.

```sh
set -eu
m=benchmarks/console/bindings/memory
xbe="$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe"
out=$(mktemp -d)
python3 "$m/memory.py" "$xbe" "$previous_build" "$out"
cmp "$out/xbox.json" "$m/xbox.json"
cmp "$out/proof.json" "$m/proof.json"
cmp "$out/empty.json" "$m/empty.json"
```

The script checks the XBE digest before and after execution and compares every executable section in guest memory with its original bytes. It reads the previous module's `xbox.mod/nodes.bin` and the [previous site list](../../next/sites.csv). Subsequent compilation and operand replay must confirm newly exposed sites.

The `conditional` array in [proof.json](proof.json) records each source and callback slot. Most rows exercise one guest dispatch with a naturally populated object or a registration or argument sequence. They establish a possible target for that object. Rows with `hits` instead count transfers inside complete routine exercises, including two sorts with independent result checks. The `open` array covers only this script's cohort. Other probes handle two memory callers of the same application global, additional register calls and empty video fields.

For diagnostics, `--probe base` runs the original callback set, `--probe glyph` adds two forced FreeType glyph loads, and `--probe hints` adds six SDL hint changes. The default runs all three in one session. The glyph probe verifies the class selected by the guest, the four dispatch counts and an empty destructor slot. The SDL probe follows guest registrations before changing each hint through the API. Empty fields never enter the manifest.

[Empty method checks](empty.json) run after the hub and XID classes register. The other six USB class slots are zero. The original instructions bypass those calls. The same test runs four cleanup guards at each of 64 array indices. These are 256 branch checks across four open sites. A nonzero registration in another state would need its own replay.
