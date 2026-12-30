# Wiicross optional callbacks

[recover.py](recover.py) exercises original PowerPC instructions at 24 GameCube and 31 Wii conditional callback sites. It checks the DOL digest and code section before and after the probes. The guest runs in Unicorn with a separate stack and temporary objects. The host supplies no function address.

The [GameCube checks](gamecube-checks.json) and [Wii checks](wii-checks.json) record start address, controlling branch, observed destination and the number of guest instructions per path. Several trials can cover the same PC. Each verifies a bypass only under the stated condition. No call was observed on these paths, so the two independent manifests contain no new edges. Do not merge an empty manifest over an earlier set of recovered calls.

## Reproduction

With Unicorn 2.1.4 installed, run the following commands from the repository root. Set `fixtures` to the directory containing the private `ppc` subdirectory.

```sh
set -eu
d=benchmarks/console/finish/ppc
out=$(mktemp -d)
for k in gamecube wii; do
    python3 "$d/recover.py" "$k" "$fixtures/ppc/$k.dol" "$out"
    cmp "$d/$k.json" "$out/$k.json"
    cmp "$d/$k-checks.json" "$out/$k-checks.json"
done
```

## What the paths establish

* For libpng the read and write callers supply the default arguments. The probe starts with nonzero incoming arguments and an allocation filled with 0xff. Guest code selects the built-in allocator, clears the structure and assigns the error and memory callbacks. The host supplies the allocation result and a normal return from setjmp. Probes then enter the individual consumer blocks against this initial state. The default deallocator wrapper clears its own argument.
* The serial listener loop walks every BSS entry. Both channel paths read the linked data table with each relevant index. The exit tests follow the linked runtime data pointer to its empty list, a common guard for all three exit calls on each console. The startup sequence supplies the small-data base for the remaining global fields. Hardware transactions are outside these probes.
* The Wii HCI initializer clears a 92-byte allocation. The synchronous IPC caller clears a 20-byte block before its completion logic. Those two tests substitute scratch allocations initially filled with 0xff. They exercise the state before any subsequent registration.
* Records labeled `empty scratch` assume absent fields in a test object. They establish the branch behavior for that input only. They cannot establish the value held by a live object.

A different registration, active device or later lifecycle state may reach a callback. A bypass alone cannot determine its target or prove the call unreachable in gameplay.

## Fresh gameplay checkpoints

Dolphin 5.0-17995 ran each unmodified DOL up to the return from level selection. The host captured registers, 24 MiB of RAM, input, clock observations and framebuffer hashes. The same linked modules used for the console-wide checks then ran the game code from that point. For the exact SDK service boundary, see the [replay harness](../../next/nintendo/README.md). This verifies gameplay from a checkpoint. It leaves startup, device enumeration and menu traversal to Dolphin.

| Test | [GameCube](gamecube-play.json) | [Wii](wii-play.json) |
|---|---:|---:|
| Guest steps | 99,537,960 | 102,853,337 |
| Replay CPU time | 3.588 s | 3.568 s |
| Board states | 38 / 38 | 38 / 38 |
| 614,400-byte framebuffers | 38 / 38 | 38 / 38 |
| Distinct framebuffer images | 31 | 31 |
| Ordered branch targets | 87 / 87 | 87 / 87 |

CPU times are individual replays. The comparisons use board contents and images captured in each corresponding run. Clocks and inputs can differ between captures. Both games ended this test at (4, 4) with two errors, one filled cell and 63 marks. Both DOL file hashes matched before and after the tests.

The [field checker](checkfields.py) reads the linked globals and the Wii controller fields from the matching checkpoint. It skips temporary allocations without a known live owner. For [12 GameCube sites](gamecube-fields.json) and [11 Wii sites](wii-fields.json), all sampled fields were zero at level entry. Some sites share fields and some inspect several channels. These observations complement the guard probes. They cannot establish a permanent absence of callbacks. The separate registered and temporary Wii tests reproduced the nine prior targets on the fresh checkpoint.

## Repeat the capture

Use the [Dolphin build](../../gameplay/dolphin/README.md) with the EXI idle-clock change, Xvfb, xauth, software OpenGL, libXtst and the Python dependencies from the linked benchmark. Run from the repository root after rerun.sh builds the modules. Use a scratch directory without existing gamecube-private or wii-private folders.

~~~sh
export DOLPHIN=/path/to/dolphin-emu-nogui
bash benchmarks/console/finish/capture.sh "$fixtures" "$scratch"
~~~

The measured Ubuntu 24.04 build used the pinned Debian source and patch archives, GCC 13, an isolated library prefix and the no-GUI OpenGL target. With glslang 15.1.0 the optional RenderDoc source-file and source-text annotations in VideoCommon/Spirv.cpp were omitted. The build used the imgui and stb include directories, shared libcurl and the glslang and SPIRV static libraries. This affects emulator build compatibility. The application binaries and guest code stayed unchanged. Emulator SHA-256 was e64912b68af3f5c561143ba0dabb43e6e8a6dabd16aa2e44b1fb4d7ac1ebad67.
