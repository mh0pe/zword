# Running the four homebrew releases in emulators

All four guest executables ran. The Wii release reached the in-game pause menu and the PS2 release drew the level selector under normal emulator timing. The [service-profile run](../runtime/README.md) provides the generated-C comparison. No title completed an end-to-end equivalence test.

| Platform | Emulator and unmodified release | Progress and limits |
|---|---|---|
| GameCube | Dolphin 5.0-17995, Wiicross 1.01 | Booted to device initialization. Black output, including a separate run with the speed limit removed. Two SD startup calls returned. The third entered `0x800264bc` and did not return to `0x80010314` within the debugger window. |
| Wii | Dolphin 5.0-17995, Wiicross 1.01 | Reached the title, mode and puzzle selection screens and the in-game pause menu with emulated controller input. |
| PS2 | [Play! 0.77-22-gfcca0c4](play/README.md), Dungeon Game | Drew the level selector. Execution then repeatedly visited `draw_wait_finish` at `0x12ab00` through the 55 million block cutoff. |
| Xbox | [Cxbx-Reloaded CI-585c49a](xbox/summary.json), Neverball nxdk v0.2.0-alpha.2 | Default setup repeatedly polled an audio address. In devkit mode with the game's no-audio marker, SDL, joystick setup, a 640×480 GLES context and material initialization ran. Last logged stage was `main_preload`. All 15 display samples were black in 75 seconds. |

## Observed destinations

One pair is a guest indirect instruction and one of its observed destinations. Repeated visits contribute to the event total. The Xbox row uses **Unicorn CPU execution** of selected guest routines with Zword's service state. Cxbx provided startup evidence only. Counts exclude the diagnostic variants below, null destinations, returns and the separate injected dispatch tests.

| Source | Events | Pairs | New calls | New jumps | Combined pairs | Combined sites / dynamic sites |
|---|---:|---:|---:|---:|---:|---:|
| Dolphin, GameCube | 164 | 32 | 10 | 18 | 47 | 28 / 183 |
| Dolphin, Wii | 300 | 68 | 22 | 39 | 82 | 48 / 207 |
| Play!, PS2 | 21,025 | 38 | 12 | 14 | 62 | 31 / 141 |
| Unicorn, Xbox | 2,296 | 176 | 0 | 0 | 261 | 73 / 1,155 |
| **Total** | **23,785** | **314** | **44** | **71** | **452** | **180 / 1,686** |

Of 314 observed pairs, 199 also appeared in the previous 337 service-profile pairs. The union adds **115 pairs** across 53 previously unseen sites and seven previously covered sites. It reaches 76 destination addresses absent from the previous modules. Rebuilding added 9,612 guest instruction addresses, taking the total from 618,683 to 628,295. This exposed 25 more dynamic sites. Of the new total, 1,506 sites still lack observations. The graph keeps unknown destinations open.

[Checks](checks.json) confirm every combined source and destination is present in the rebuilt modules. All 3,372 injected transfers passed. The generated-C service probes still returned normally in 4,085 of 6,376 cases at 65,536 instructions per entry. All four replay logs were byte-identical to the previous run. The new pairs broaden the compiled graph but the service fixtures do not exercise them. Neither a normal return nor an observed transfer establishes semantic equivalence or exhaustive dispatch.

[Per-pair counts](observations.csv) · [Emulator observations](observed) · [Combined manifests](combined) · [Verifier](verify.py)

## Additional experiments

* **GameCube.** The three targets at `0x80010310` were `0x80026524`, `0x80026444` and `0x800264bc`. A separate copy returning false at the third startup routine reached the title, puzzle selector and pause menu. This narrows the boot problem to that path. The copy and its traces are excluded from the manifests.
* **PS2.** [Delaying existing GS FINISH events](play/README.md) in the emulator to the second horizontal blank produced [45 pairs](play/ps2-hblank.json) and reached level logic, camera dispatch and a HUD over a black scene. Full scene rendering remains unverified. The game ELF stayed unchanged.
* **Xbox.** [Unicorn 2.1.4](xbox/unicorn.json) ran the release x86 code using the profile RAM, TLS and kernel adapter. All 315 contexts matched the generated C in ordered targets and exit category, including all 126 state-table pairs. There were 282 normal returns, 22 instruction limits and 11 null targets. This isolates the CPU comparison from the Cxbx boot. A separate [40-second Wine exception sample](xbox/pc-samples.json) yielded 522 distinct PCs in the XBE text interval. 508 were in the C module. These samples include MMIO and cannot establish indirect transfers.

## Rebuild and check

Run from the repository root on Linux with the [pinned fixtures](../README.md#reproduce), `fixtures` and `ZWORD_CONSOLE` from that setup. Use trusted inputs. The verifier also runs without arguments to check the checked-in manifests and counts without a compiler or emulators.

```sh
set -e
bench=benchmarks/console
emu=$bench/emulators
d=$(mktemp -d)
python3 "$emu/verify.py"
python3 "$bench/corpus.py" "$ZWORD_CONSOLE" "$fixtures" "$d/bound" \
    --supplemental "$bench/runtime/supplemental.json" --bindings "$bench/runtime" -j 7
python3 "$bench/corpus.py" "$ZWORD_CONSOLE" "$fixtures" "$d/lift" \
    --supplemental "$bench/runtime/supplemental.json" --bindings "$emu/combined" -j 7
python3 "$bench/services.py" "$fixtures" "$d/lift" "$d/replay" --budget 65536
python3 "$emu/verify.py" "$d/lift" "$d/replay" --previous "$d/bound" >"$d/checks.json"
diff -u "$emu/checks.json" "$d/checks.json"
```

The service-only `--check` requires every binding to recur in the service fixtures. For this union the verifier instead checks that the unused pairs exactly match the emulator additions and every original pair was entered.

## Capture fresh observations

**Dolphin.** We used the Debian amd64 package `dolphin-emu 5.0-17995-1` (SHA-256 `d67a19db21f48907a8d1dcac2342da9e196647fcd1b7186fe7b404b26e757430`), Xvfb, Mesa software GL, single CPU thread and disabled host audio. Use a short absolute scratch path for the local debugger socket. The interpreter and JIT64 traces are pooled per platform. The JIT64 GameCube run uses empty memory card slots.

```sh
for p in gamecube wii; do
    for mode in interpreter jit; do
        xvfb-run -a bash "$emu/dolphin.sh" "$p" "$mode" "$fixtures" "$d/bound" "$d/$p-$mode"
    done
done
```

[The tracer](dolphin_trace.py) sets breakpoints at eligible indirect branches from the earlier graph, checks the live instruction against the DOL, reads CTR or LR and steps once. A pair requires the predicted PC to equal the actual next PC in a DOL text section. The log rows give the site, predicted PC and next PC. Limits are six visits per site per run, 105 seconds for the trace loop and a 30-second socket timeout. A second JIT64 run reproduced 32/32 GameCube and 67/68 Wii pairs. The Wii call from `0x80034c80` to `0x80030670` was observed only on the original JIT64 run. Counts vary with input and timing. Visual checks used separate runs with the same pad mapping. Return selects Start, A and B use the corresponding letter keys, and the right and down arrows navigate.

**Play!** Follow the [core build and capture instructions](play/README.md). Only the baseline schedule contributes events. The logger requires a register target, the next executed EE block and the live PC to agree after the delay slot.

**Cxbx.** Use [the pinned versions and data checks](xbox/summary.json) and [launch script](xbox/replay.sh) in a fresh scratch directory. The run verified 1,438 non-audio release files. [The PC filter](xbox/pc_samples.py) is for the separate exception sample. Keep raw Wine logs private.

**Unicorn.** With Unicorn 2.1.4 and Capstone 5.0.7, use the same rebuilt service log for the comparison.

```sh
python3 "$bench/uc_xbox.py" "$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe" "$d/uc" \
    --profile-log "$d/replay/xbox.log" --witnesses "$d/replay/witnesses.csv"
diff -u "$emu/xbox/unicorn.json" "$d/uc/summary.json"
```
