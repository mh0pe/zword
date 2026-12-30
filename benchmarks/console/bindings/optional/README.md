# Xbox optional SDL and JPEG callbacks

The [probe](optional.py) checks the Neverball XBE in Unicorn. It verifies the disk image and executable sections and requires the tested sites to appear in the generated module.

* The XBE's joystick allocator supplies object storage. Instructions from `0xfe0fb` install driver `0x2132f4` at offset `0x50`. The lookup at `0xfe770` selects offset `0x20` and the tail jump at `0xfe77b` reaches `0x14ae10` with the original stack pointer. This [observation](observations.json) is the sole entry in the [binding manifest](xbox.json). The test exercises the dispatch path without requiring an attached controller.
* The SDL probe samples the release after video initialization and again after window creation. The live table has no methods for 20 mouse sites and one additional video site. The guest's original checks bypassed these calls both times.
* The [in-memory JPEG test](../../closure/codec.py) supplies a snapshot for each of three inputs. Baseline RGB, progressive RGB and grayscale images all left the progress manager at `cinfo+8` empty. Its three guards skipped the calls.

The [empty slots](empty.json) record each conditional path's start and observed destination. These results describe the sampled states and paths. In particular, `0x101e76` has another predecessor through `0x101e28` outside the tested block. None of these skips establishes a call target or proves the site unreachable for every input.

Use the [memory probe dependencies](../memory/README.md) and Pillow. Run from the repository root.

```sh
set -eu
p=benchmarks/console/bindings/optional
out=$(mktemp -d)
python3 "$p/optional.py" "$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe" "$build" "$out"
for file in xbox.json observations.json empty.json; do
    cmp "$out/$file" "$p/$file"
done
```
