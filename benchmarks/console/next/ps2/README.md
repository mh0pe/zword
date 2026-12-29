# Dungeon Game on PS2

The run uses the original ELF, Zword-generated C for the game, and Play! for platform emulation and the remaining guest code. The game reaches the level through its own startup and menu. No saved states, guest code edits, scripted memory injections, or direct calls to level or player functions are used.

## Reproduction

Use the Linux x86-64 host dependencies and matching Play! sources, Play! core and libretro header from the [original emulator test](../../gameplay/play/README.md). Set `fixtures` to the absolute fixture directory, and `scratch` to a fresh directory containing `src/`, `play_libretro.so`, and `libretro.h`. Run the following commands from the repository root. The first steps produce the application module with the corrected startup calls and indexed dispatch. A previously generated matching module can also be used.

```sh
set -eu
b="$PWD/benchmarks/console"
z="$PWD/target/debug/zword-console"
elf="$fixtures/ps2/source/demos/bin/dungeon_game.elf"
cargo build --locked --bin zword-console
python3 "$b/next/report.py" merge "$scratch/combined"
python3 "$b/corpus.py" "$z" "$fixtures" "$scratch/build" -j 4 \
    --supplemental "$scratch/combined/supplemental.json" --bindings "$scratch/combined" --trace-sites
cd "$scratch"
python3 "$b/next/ps2/replay.py" "$elf" "$scratch/build/ps2.mod"
python3 "$b/next/ps2/compare.py" "$elf" "$scratch/build/ps2.mod" > evidence.json
```

Each mode starts a new process. Private framebuffer captures, generated host sources and logs remain in the scratch directory. The comparison checks both the contemporaneous Play! reference and the pair sets in the [previous independent trace](../../gameplay/play/observations.tsv).

## Execution boundary

The harness rebuilds the host's basic block compilation method from the pinned Play! source. At EE block entry, the application ranges `[0x118318,0x125288)` and `[0x134ba8,0x134c30)` dispatch through `zmodule()->step`. This covers main, gamepad handling, camera, entities, game world, level loading, update logic, and the game's calls to draw the scene and overlays. The bridge copies register state and shares Play!'s guest RAM. Device accesses go through the emulator. A missing generated PC, unmapped access, failed service or guest fault terminates the run. Every reported C indirect transfer requires the resulting PC of a successful step to equal the observed destination.

Play! runs the boot code, SDK and other routines outside those ranges, including codecs, math helpers and low-level graphics. Its normal platform implementation handles SIF, pad transport and graphics output. This result tests the translated application with an emulator backend. It leaves Zword's standalone PS2 boot and device implementation unverified.

Both modes retain the [documented GS FINISH timing and one-block rounding settings](../../gameplay/play/README.md). The harness checks the ELF digest before and after each run, validates the module ABI and image ID, and compares the in-memory text range against the ELF at main and every observed world update.

The EE code cache normally shares identical instruction bytes at different addresses. Our compiled hooks carry PCs, so the harness recompiles those entries at their actual addresses. It keeps the Play! block epilog, including its native cycle quota and branch linking. The same hook setup runs in reference mode with no translated steps.

The frontend and VM execute on different threads. Sampling input by frontend iteration caused occasional one-frame differences. Both runs now poll libretro at the VM's VBlank pad-delivery point. The input script uses the number of observed world update entries as its clock. Cross selects the level on ticks 5 to 10. The attack mode also presses Up on 605 to 650, Left on 680 to 709 and Cross on 725 to 733. Polls go through the normal controller interface. The verifier checks the actual camera virtual calls, player coordinates, animation state, attack flag and center color diversity of each image.

## Measurement

See [evidence.json](evidence.json) for the captured checks. Each process ran 780 libretro iterations with 781 video callbacks. The application executed 779 world update entries and 779 3D draw entries in C per mode. All 780 comparisons of loaded text per process matched, including the reference processes.

| Input | C steps | C transfers | C pairs | Whole-run pairs | Player samples equal | RGBA buffers equal | Play! seconds | Mixed seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Idle | 61,294,565 | 2,084 | 5 | 51 | 104/104 | 4/4 | 35.26 | 40.11 |
| Move and attack | 61,561,189 | 2,111 | 9 | 55 | 104/104 | 4/4 | 29.86 | 33.74 |

The idle control stayed at X/Z 30/10. With input the position changed to 30.547523/7.182488 at update 660 and 28.794252/7.711896 at 720. The player selected animation 2 and the attack bit rose at update 735. The test establishes this transition without making a damage claim. The comparison uses the coordinates as printed to six decimal places. The 640×448 buffers match byte for byte at video callbacks 600, 660, 720 and 750. It does not test all rendered frames.

Every generated pair had the same count as Play!. The complete pair sets matched. The only count discrepancy occurred outside the application in `draw_texture_transfer` at `0x12abb4 → 0x12adac`. Idle recorded 5,196 versus 5,207 jumps, and attack 5,118 versus 5,131. Pair and count rows in the JSON list site, destination, mixed count and reference count. Elapsed times cover full process execution with software rendering and instrumentation. The controls and mixed processes ran concurrently on a shared VM. These timings do not isolate CPU translation speed.

## Correcting the startup trace

The comparison decodes the two startup calls directly from the verified ELF. Each uses `lui t0,hi` and `addiu t0,t0,lo`, followed by a zero check, its NOP delay slot, `jalr t0`, and another NOP. The two four-word tails are byte-identical. Sharing the compiled tail caused the embedded site of the first JALR to appear in the older log for both calls.

| LUI and ADDIU PCs | High and signed low | JALR | Target |
| --- | --- | --- | --- |
| `0x100180`, `0x100184` | `0x12`, `0x6ec0` | `0x100190` | `0x126ec0` |
| `0x100198`, `0x10019c` | `0x13`, `0x5d98` | `0x1001a8` | `0x135d98` |

The recorded `0x100190 → 0x135d98` attribution is wrong. Each of the four new runs executed each corrected pair once. The 36-pair service control recorded only the first valid call and the 43-pair startup service profile recorded both. Three additional call sites `0x125be8`, `0x1260ac` and `0x1260bc` now appear at their own addresses with destination `0x135bd8`. All four corrected sites already had independent controlled observations in [the previous EE analysis](../../closure/ppc_ee/README.md).

None of these changes assign targets to the [48 remaining callback sites](../../gaps/ps2/sites.csv). The decoder uses the memory path, two decoder APIs need an external callback structure, the sound slots start unregistered, and the SDK exit list starts empty. No new target for those sites appeared under either input script.
