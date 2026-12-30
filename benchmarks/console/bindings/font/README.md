# Xbox FreeType callbacks

The [probe](font.py) opens the [small variable font](../../gaps/hinting/xbox_hinting.py) using the original Neverball XBE. It checks glyph widths, outline and bitmap objects, the driver and service records, and the finalizer registered by the auto-hinter. All reported destinations come from the guest. The executable sections and the on-disk image must compare equal after execution.

The [observations](observations.json) distinguish two tests.

* Seven sites with `hits` were reached during complete function calls. These include single and batch advance queries, service lookup and a tail jump for glyph names, glyph translation and restoration while rendering, and auto-hinter cleanup when closing the font. Glyph-name lookup reached the service but returned error 7 because the underlying PSNames provider was absent.
* Six sites with `start` exercised original instruction sequences given objects from the guest. The test replays three cleanup paths, driver size selection and two SFNT methods. Cleanup uses the outline and bitmap classes where applicable. These conditional sequences establish eight address pairs. They do not establish a failure, fixed-size strike, or specific font table during regular gameplay.

Another [15 sites](empty.json) had empty methods or no backing provider in this font instance. These include client finalizers, incremental input, the two selected Unicode maps' cleanup function and PSNames. Access to a service through an external font provider would require another test. No empty slot enters the [binding manifest](xbox.json).

Use the same dependencies as the [memory probe](../memory/README.md) from the repository root with an absolute fixture path and module build directory.

```sh
set -eu
f=benchmarks/console/bindings/font
out=$(mktemp -d)
python3 "$f/font.py" "$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe" "$build" "$out"
for file in xbox.json observations.json empty.json; do
    cmp "$out/$file" "$f/$file"
done
```
