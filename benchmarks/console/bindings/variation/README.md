# Xbox variation selector cleanup

The [probe](variation.py) adds a format 14 Unicode variation sequence to the synthetic font used in the [hinting test](../../gaps/hinting/xbox_hinting.py). The unmodified XBE creates the map and binds its finalizer. This exercises a method absent from both maps in the original [font probe](../font/README.md).

The [observations](observations.json) cover three [bindings](xbox.json). Two conditional cleanup sequences load the method and enter the finalizer using the guest-created map. The final call at `0x14f182` occurs during normal font teardown. This establishes dispatch for the synthetic font and makes no claim about the game's assets.

Use the [memory probe dependencies](../memory/README.md) and run from the repository root.

```sh
set -eu
v=benchmarks/console/bindings/variation
out=$(mktemp -d)
python3 "$v/variation.py" "$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe" "$build" "$out"
for file in xbox.json observations.json; do
    cmp "$out/$file" "$v/$file"
done
```
