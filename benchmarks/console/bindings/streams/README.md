# Xbox Vorbis stream callbacks

The [probe](streams.py) replays the Neverball XBE's setup from `0x33233` with scratch storage and a nonzero opaque source handle. The original code loads four methods from `0x2109e4`, calls `ov_open_callbacks` and forwards its arguments. The first seek uses a stack copy. The probe skips the I/O body and its return status, then resumes at `0xa6b7f` for the unconditional object setup. It verifies that the object and the stack copy contain the same four methods as the release image.

Five more call sites use the resulting object. The guest allocates the read buffer. At each transfer, the probe checks the arguments, slot, executable destination, stack and return address. The [observations](observations.json) record each instruction sequence and its [binding](xbox.json). All six tests stop on entry to the callback. They exercise conditional dispatch without media assets or playback. They do not establish that these calls occurred in gameplay.

Use the dependencies of the [memory probe](../memory/README.md). Run from the repository root with absolute paths for the fixtures and module build.

```sh
set -eu
s=benchmarks/console/bindings/streams
out=$(mktemp -d)
python3 "$s/streams.py" "$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe" "$build" "$out"
for file in xbox.json observations.json; do
    cmp "$out/$file" "$s/$file"
done
```
