# Gameplay traces and generated C

See the [follow-up results](../closure/README.md) for the Xbox display adapter, virtual controller tests and expanded indirect-site ledger. The results below preserve the original benchmark.

Three releases reached visible, input-controlled gameplay. Xbox ran a recorded level under Cxbx and responded to test inputs in a separate headless CPU run. The Xbox display and controller remain unresolved. All four release files retained their [pinned SHA-256 values](checks.json). The test uses emulator settings, emulator code changes and external inputs. Cxbx also intercepts timing instructions in memory during normal emulation.

## What ran

| Release | Emulator and change | Evidence of gameplay |
| --- | --- | --- |
| GameCube Wiicross 1.01 | [Dolphin](dolphin/README.md) completes immediate EXI clocks with chip select deasserted | Played normal and free boards, added and removed marks and filled cells. The free run confirmed 998 transfers. |
| Wii Wiicross 1.01 | [Dolphin](../emulators/dolphin.sh) with the in-game GameCube pad option and no emulated IR pointer | Moved the cursor, marked the first puzzle and triggered a wrong-cell penalty. The clock advanced from 00:08 to 01:10. |
| PS2 Dungeon Game | [Play!](play/README.md) defers GS FINISH for two horizontal blanks and uses nearest rounding in the draw batch block | Entered a visible 3D dungeon. The player moved relative to idle. Cross selected attack animation 2 and set the attack flag. The movement run verified 34,212 transfers. |
| Xbox Neverball NXDK | [Cxbx-Reloaded](xbox/console/README.md) with default timing interception, non-audio data, game settings and bundled replays | The [attract replay](xbox/console/summary.json) reached 234 distinct ball positions. Coins rose from 4 to 9. All 82 screen samples were black and no guest controller was detected. |

Cxbx completed 454 swaps. The game selected `demo1.nbr` on `map-medium/locks.sol`. The live performance counter changed and the emulator intercepted RDTSC at `0x1477b2`. The executable on disk stayed identical. The host probes only observed state. Cxbx's graphics and USB paths still need work or another emulator with suitable locally supplied firmware. The consolidated Cxbx scripts passed syntax checks. The recorded results came from the individual launches and debugger attachments.

### Xbox physics in generated C

The [Unicorn driver](physics/README.md) used the original XBE and the shipped Easy 1 level in a warm level cache. It called the game's input API with idle and opposite tilt inputs. The guest initialized the ball, advanced the simulation and chose the callback targets. The [C replay](physics/compare_frame.py) began at the first server step of each trial using local snapshots of the same state. No captured RAM, level files, screenshots or game code are distributed here.

| Input X | Ball Z after 30 ticks | Z velocity | Bit-exact ticks | Calls reproduced |
| ---: | ---: | ---: | ---: | ---: |
| 0 | -1.000000 | 0 | 30/30 | 75 |
| +0.75 | -0.948174 | +0.397475 | 30/30 | 75 |
| -0.75 | -1.051826 | -0.397475 | 30/30 | 75 |

All [630 float words](physics/frame-checks.json) matched [the reference](physics/physics.json) across position, velocity and tilt. Each trial also matched 1,380 InterlockedExchange calls, 30 lockstep calls at `0x4ca81 → 0x4e930` and 45 simulation callbacks at `0x6ad44 → 0x508b0`. This compares 90 complete server steps from controlled initial states. Rendering, USB input, full startup in C and long sessions remain untested by this comparison.

## Translation and replay

A pair is one indirect site, destination and transfer kind. A site can have many observed destinations. The prior run had 452 pairs at 180 of 1,686 dynamic sites. After merging the gameplay observations and CPU probes, Zword compiled 636,744 instruction addresses, up from 628,295. The larger graph exposes additional dynamic sites.

| Platform | New pairs | All pairs | Sites with a target | Sites without a target | Pairs in service run | Normal service returns / original entries | Linked checks passed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| GameCube | 39 | 86 | 47/210 | 163 | 19 | 301/918 | 152,732 |
| Wii | 53 | 135 | 82/247 | 165 | 21 | 358/1,183 | 152,732 |
| PS2 | 10 | 72 | 41/141 | 100 | 36 | 567/781 | 20,480 |
| Xbox | 37 | 298 | 78/1,156 | 1,078 | 261 | 2,865/3,494 | 384 |
| Total | 139 | 591 | 248/1,754 | 1,506 | 337 | 4,091/6,376 | 326,328 |

* The 139 additions include 94 calls and 45 jumps. They cover 68 previously unobserved sites. Xbox contributions overlap. [Cxbx](xbox/console/branches.json) recorded six pairs, [additional state probes](xbox/unicorn.json) recorded 119 and [physics](physics/xbox.json) recorded four including setup.
* Generated C passed 591 branch-operand replays and 3,508 synthetic dispatch checks. Every recorded destination is in the graph. The 65,536-instruction service runs entered 337 of the 591 pairs. The remaining 254 need other execution contexts. Missing observations are left open, including sites where a single observed target may be incomplete.
* The service profile produced 4,091 normal returns, up from 4,085. Its control produced 3,521. Six Xbox probes now return after correcting x87 stores to the next empty physical stack slot and masked invalid remainders. A return establishes bounded progress with fixture state. There are still 2,285 nonreturns. No claim of whole-game C equivalence follows from these probes.
* All [326,328 linked source or reference cases](source-checks.json) across 23 routine and platform combinations passed. These are correctness counts. Instrumentation and software rendering affect wall time.
* The [315 Xbox state-table cases](xbox/table-checks.json) matched ordered targets and exit categories. The [140 additional cases](xbox/states-checks.json) also agreed, including 110 returns, 19 budget stops and 11 unmapped reads. The optional Xbox write-combine flush and DMA PUT latch handle the observed memory transactions. They do not render a frame. Rebuild callers and modules together because the CPU structure now includes an optional I/O write hook.

## Reproduce the generated-C checks

Use the [pinned fixture setup](../README.md#reproduce) on Linux with a fresh output directory. The final replay used Python 3, Capstone 5.0.7, Unicorn 2.1.4 and a C11 compiler. Set `fixtures` to the fixture root and `level` to the local `Neverball/map-easy/easy.sol` from that Xbox release. Keep generated native code and captured memory local. The four benchmark input files must match the SHA-256 values in the manifests. The build uses the original 6,376 entries and the 62 previously identified supplemental roots.

```sh
set -e
bench=benchmarks/console
gp=$bench/gameplay
d=$(mktemp -d)
export ZWORD_CONSOLE="$PWD/target/debug/zword-console"
cargo build --locked --bin zword-console
cargo test --locked --bin zword-console
python3 "$bench/binding_test.py" "$ZWORD_CONSOLE"
python3 "$bench/module_test.py" "$ZWORD_CONSOLE"
python3 "$bench/conformance.py" "$ZWORD_CONSOLE"
python3 "$gp/evidence.py" "$fixtures"
python3 "$gp/merge.py" "$d/traces" \
    --gamecube "$gp/dolphin/gamecube.json" --wii "$gp/observed/wii.json" \
    --ps2 "$gp/play/ps2.json" --xbox "$gp/xbox/cpu.json" \
    --xbox "$gp/xbox/cxbx.json" --xbox "$gp/physics/xbox.json"
diff -ru "$gp/combined" "$d/traces/combined"
python3 "$bench/corpus.py" "$ZWORD_CONSOLE" "$fixtures" "$d/build" -j 4 \
    --supplemental "$bench/runtime/supplemental.json" \
    --bindings "$d/traces/combined" --trace-sites
python3 "$bench/services.py" "$fixtures" "$d/build" "$d/replay" --budget 65536
python3 "$gp/verify.py" "$fixtures" "$d/build" "$d/replay" >"$d/checks.json"
diff -u "$gp/checks.json" "$d/checks.json"
python3 "$bench/power.py" --bin "$ZWORD_CONSOLE" --cache "$fixtures/ppc" --linked
python3 "$bench/ps2.py" "$ZWORD_CONSOLE" "$fixtures/ps2" --linked
python3 "$bench/xbox.py" "$ZWORD_CONSOLE" "$fixtures/xbox" --linked
xbe="$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe"
python3 "$bench/uc_xbox.py" "$xbe" "$d/uc" --profile-log "$d/replay/xbox.log" \
    --witnesses "$d/replay/witnesses.csv"
python3 "$gp/xbox_states.py" "$xbe" "$d/contexts"
python3 "$gp/compare_states.py" "$xbe" "$d/build/xbox.mod" "$d/contexts" >"$d/states.json"
diff -u "$gp/xbox/states-checks.json" "$d/states.json"
python3 "$gp/physics/xbox_physics.py" "$xbe" "$level" "$d/game" \
    --bench "$bench" --snapshot "$d/private"
python3 "$gp/physics/compare_frame.py" "$xbe" "$d/build/xbox.mod" \
    "$d/private" "$d/game/physics.json" >"$d/frame.json"
diff -u "$gp/physics/frame-checks.json" "$d/frame.json"
```

Use [the GameCube runner](dolphin/README.md) for the Dolphin build with EXI completion and [the Play! runner](play/README.md) for PS2. For Wii use the [pinned Dolphin build](../emulators/README.md#capture-fresh-observations), Xvfb, Pillow and xdotool.

```sh
TRACE_MODE=gameplay xvfb-run -a -s '-screen 0 1024x768x24 -nolisten tcp' \
    bash "$bench/emulators/dolphin.sh" wii jit "$fixtures" "$d/build" "$d/wii"
```

The Wii script disables the emulated IR pointer, assigns a GameCube pad and chooses that controller in the game's own options menu. It uses wall time to send inputs. Check the frames locally because host speed affects when menus appear. [The counts](wii-visits.csv) pool six traces, including startup, menu navigation and the [interactive board run](wii-frames.json). A single run can exercise a subset of this union. Counts include repeated visits.

## What a binding proves

`--trace-sites` requires both `--entries` and `--bindings`. Zword first follows the original roots and any reachable observed destinations. It adds disconnected, validated indirect sites as extra translation roots and reports them separately in `trace_roots`. These roots do not inflate the candidate denominator. The option rejects contradictory static targets, unapplied observations and missing destinations. Runtime choices retain normal dynamic dispatch and `--strict` still rejects unresolved graphs.

[The verifier](verify.py) checks the exact union, every source and destination PC, the dynamic classification, and the replay outcomes. Its one-instruction checks supply the captured destination operand to the actual branch in generated C with controlled surrounding state. They test dispatch and do not establish how the game computed the operand. Only executed pairs are included. The [checks](checks.json) list every remaining unobserved site by platform.
