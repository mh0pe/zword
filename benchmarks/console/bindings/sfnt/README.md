# Xbox SFNT callback coverage

The [probe](sfnt.py) adds vertical metrics to the [synthetic font](../../gaps/hinting/xbox_hinting.py) and opens it with the original Neverball XBE. The guest's TrueType driver returns horizontal and vertical advances of 600 and 1,100 units for glyph A. A separate lookup for the missing `bhed` table returns error 142 after calling the guest's table method.

Those three calls run through complete functions. The fourth [observation](observations.json) starts inside the strike-selection branch at `0x188295` with the guest's face and size. It verifies the arguments and [target](xbox.json) at callback entry. The scalable test font does not take that bitmap branch during normal use.

Use the [memory probe dependencies](../memory/README.md) and run from the repository root with a module build containing all four sites.

```sh
set -eu
s=benchmarks/console/bindings/sfnt
out=$(mktemp -d)
python3 "$s/sfnt.py" "$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe" "$build" "$out"
for file in xbox.json observations.json; do
    cmp "$out/$file" "$s/$file"
done
```
