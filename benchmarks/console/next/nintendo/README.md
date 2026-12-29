# Wiicross gameplay in linked generated C

The GameCube and Wii releases each reached level 0, accepted input and presented
38 consecutive gameplay frames. This is a checkpoint-based gameplay benchmark.
Dolphin ran the hardware startup, title screen, options and level selection.
Zword started at the return from level selection, before the game parsed the
puzzle. The generated code executes level setup, the help animation, puzzle
logic, controller decisions and the software renderer. The benchmark ends at
the last presentation, before level completion. It does not measure autonomous
cold boot or exit.

| Check | GameCube | Wii |
|---|---:|---:|
| Start PC | 0x8000c524 | 0x8000e6ac |
| Guest instructions | 99,537,960 | 102,853,340 |
| Verified state blocks | 38 | 38 |
| Verified framebuffers | 38 | 38 |
| Ordered jump targets | 87 | 87 |
| Process CPU seconds | 3.932 | 4.230 |
| Gameplay CPU seconds | 0.996 | 1.004 |

Timings are single samples on a shared Linux CPU with guest C at `-O0` and
the driver at `-O3`. Process CPU time spans generated execution and output
collection. Gameplay time starts at the first clock read after the help
sequence. Neither includes Dolphin, initialization of the checkpoint, module
builds or the separate verification process. No real-time frame rate is implied.

## Verification

The input is a read-only, locally supplied release DOL. The capture harness runs
Dolphin in its own X server, disables cheats and supplies actual GC pad input
over X11. Wii selects the GameCube pad option using the menu and checks that
selection in memory. An isolated debugger socket reads 24 MiB of MEM1, all
general registers and the control registers. This is a boundary with no live
floating-point inputs in the tested path. The driver maps cached and uncached
MEM1 through the same bytes. It supplies recorded pad and wall-clock values,
uses synchronous video services, mutes sound and models a disconnected Wii
remote. Interrupt timing, audio processing, native Wiimote operation and
storage after startup are outside this check.

The driver loads one snapshot and executes the linked module continuously.
It receives no expected game state or frames. A separate process verifies
the DOL hash and text bytes before and after, and compares each presentation
with a Dolphin observation at the matching video call. Checks cover a full
2,944-byte region starting at the 225 puzzle cells, including counters and
cursor, the framebuffer pointer, and SHA-256 of all 614,400 YCbCr bytes.
This compares the game's actual framebuffer before host scaling.
Input erased an existing X at (1,1), added a new one at (3,1), made two
mistakes and correctly filled (4,4) at frame 34. The checks reject an idle
controller, black output, missing frames and differing jump order. They also
verify all 87 observed switch transfers per game by checking CTR before
the original instruction and the next PC after a single step.
`wii.json` adds seven destinations to an already-known switch. These are
additional edges and do not count as seven new sites.

## Reproduce

Use Linux with the debugger-enabled Dolphin 5.0-17995 build and the EXI idle
clock change described in the console gameplay benchmark, plus Xvfb, xauth,
Pillow, libXtst, Python 3 and a C11 compiler. Build `zword-console` with the
PowerPC `fctiwz` update. Use the console benchmark's merged binding and entry lists
from `next/report.py merge` and `corpus.py`. Set `prefix` to the directory containing `combined/*.json`
and `build/*.pcs`, and `fixtures` to the parent of `ppc`. Use absolute paths
for the following variables and a fresh scratch directory. Set `DOLPHIN_LIBS`
if the emulator requires a private library path.

```bash
export DOLPHIN=/path/to/dolphin-emu-nogui
for k in gamecube wii; do
    image="$fixtures/ppc/$k.dol"
    private="$scratch/$k-private"
    timeout -k 5 480 xvfb-run -a -s '-screen 0 800x600x24 -nolisten tcp -noreset' \
        bash capture.sh "$k" "$image" "$private"
    bash rebuild.sh "$k" "$image" "$translator" "$prefix" "$private" "$scratch/$k-run"
done
```

The Wii frame capture and the DOL post-check finished before Dolphin
stalled at process teardown. The outer timeout stopped that instance.
The launcher now bounds its shutdown wait. The original GameCube recording
used a fixed title delay. The launcher uses the same palette gate for both
platforms now.

The menu driver relies on a visible title palette and key timing. If it
misses the Wii options menu, the capture fails and needs a new private run.
The run-specific clock values, snapshot and frame hashes can change. Each
generated run must match its own captured trace. To rerun an existing
module use `python3 verify.py "$k" "$image" "$module" "$private" report.json`.
Keep the DOL, debugger checkpoints, temporary RAM, generated modules and
Dolphin user directories private. Commit only the scripts, manifests and
aggregate check reports.

## Additional dispatch evidence

Use Unicorn 2.1.4 with the same private captures. Run the checks from the
directory containing these scripts, writing into a fresh output directory.

```bash
python3 registered.py "$fixtures/ppc/wii.dol" "$scratch/wii-private" "$output"
python3 temporary.py "$fixtures/ppc/wii.dol" "$scratch/wii-private" "$output"
for k in gamecube wii; do
    python3 codec.py "$k" "$fixtures/ppc/$k.dol" "$scratch/$k-private" "$output/codec"
    python3 follow.py "$k" "$fixtures/ppc/$k.dol" "$scratch/$k-private" "$output/follow"
done
```

These controlled guest dispatches cover 23 sites on the previous open list
and three sites exposed when those destinations were linked. The manifests
contain 35 pairs from the previous list and five from the next build. The emulator executes the original loads,
CTR writes and branches, and checks the first destination PC and link
register. Each report is tied to a specific Dolphin checkpoint. These
observations concern possible dispatch destinations. The 38-frame game
sequence does not exercise these sites.

* `registered.json` covers eight Wii sites. The controller object comes
  from r13+0x234. Two callbacks are live in that object. The request
  owner is the object's first word. The test reconstructs the address
  arguments for the request completion store and checks them against
  the observed owner and callback. Six completion paths run on copies
  of that state with controlled error statuses.
* `temporary.json` covers a ninth Wii site. The live field at offset
  0x44 had already been cleared. A separate copy executes the original
  registration call and setter before running the dispatch with a
  controlled command word and status byte.
* The two `codec` manifests each cover seven sites and thirteen pairs.
  The guest initializes Vorbis floor and residue callback arrays from
  its own tables using floor types 0 and 1 and residue types 0 through 2.
  Setup, decode and cleanup blocks dispatch from these arrays. The test
  uses scratch submap data, stops at callback entry and does not execute
  the audio pipeline.
* The two `follow` manifests cover the three newly discovered sites.
  At GameCube `0x8003c428` and Wii `0x800765d0`, two Vorbis wrappers
  each select a codebook routine. The test enters each wrapper with
  one nonempty channel, executes the tail call and observes the decoder
  save the function pointer from r7 into r14. A single-stage scratch
  codebook then exercises the original indirect branch using r14.
  Wii `0x80024258` is another completion path through the same live owner
  and callback at offset 0x14. Its dispatch runs with the actual guest
  instruction sequence that constructs error status -6.

The loader stub at 0x80001800 contains a zero word followed by `STUBHAXX`
in both captures. No executable destination was claimed for it. Several
other callback slots are zero in these snapshots. A zero field at this
point cannot establish that the site is unreachable over a whole run.
