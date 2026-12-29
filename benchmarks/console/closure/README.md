# Indirect dispatch, Xbox scanout and controller tests

The [previous benchmark](../gameplay/README.md) left 1,506 indirect instructions without a recorded destination. This run recovered at least one destination for 632 of them. **874 original sites still have no recorded destination.** The expanded graph exposes 180 more sites, of which 84 have no destination yet. No game executable was patched on disk.

## Results by release

| Release | Recovered / previously open | Original still open | With a target / current sites | Current open | Distinct pairs | Normal returns / entry probes | Source checks passed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| GameCube Wiicross | 58 / 163 | 105 | 105 / 214 | 109 | 335 | 301 / 918 | 152,732 |
| Wii Wiicross | 58 / 165 | 107 | 140 / 251 | 111 | 390 | 358 / 1,183 | 152,732 |
| PS2 Dungeon Game | 52 / 100 | 48 | 93 / 141 | 48 | 168 | 567 / 781 | 20,480 |
| Xbox Neverball | 464 / 1,078 | 614 | 638 / 1,328 | 690 | 1,241 | 2,865 / 3,494 | 384 |
| **Total** | **632 / 1,506** | **874** | **976 / 1,934** | **958** | **2,134** | **4,091 / 6,376** | **326,328** |

[Per-site ledger](sites.csv) · [Generated C checks](checks.json) · [Source comparisons](source-checks.json) · [Cross-module tests](late.json)

A site is one guest instruction. A pair identifies its destination and transfer kind as well. Recording one destination leaves other possible destinations unproven. In the ledger, filter for an empty `recorded_targets` field and `initial_status=open` to recover the original outstanding list. Include `initial_status=new` to see every outstanding instruction. `live_operand` is the input needed at that point. Some instructions need populated callback objects or an interrupt return context. The 13 outstanding guarded Xbox imports use kernel services and have no recorded in-image address.

* The original 591 pairs grew by 775 calls and 768 jumps. Of 632 sites newly covered in the original list, 246 were reached through complete Xbox routine tests. The other 386 have controlled evidence from dispatch sequences, callback objects and comparator tests. Of the 2,134 pairs, 1,045 appear only in these controlled tests. A slice that terminates at the destination establishes the transition under its input assumptions. It does not establish reachability during normal play.
* Generated C compiled 665,021 instruction nodes with zero reported translation gaps in these graphs. It passed 2,134 recorded operand replays and 3,868 synthetic dispatch checks. The 65,536-instruction service probes entered 337 pairs. All four service logs matched the previous run byte for byte. The number of normal returns was unchanged. Out-of-context entry probes can require state or services absent from this profile.
* The [23 source comparisons](source-checks.json) comprise 17 linked routines and six inline checks. These functional tests do not measure full-game equivalence or speed.

### Independent instruction checks

[Unicorn and generated C](differential.json) agreed on the destination, integer register values and tested link effects in 4,068 trials. One controlled destination was used at each of 1,934 sites. The remaining 2,134 trials used the recorded pairs. The [harness](differential.py) runs the original transfer bytes at the original PC. It checks PowerPC LR and CTR, Xbox stack pointer and return word, and EE integer effects including the actual delay slot and its memory word where applicable. The EE comparison uses the MIPS64 instruction subset exercised here. It covers 141 distinct delay slots. These tests supply input state and cannot establish that a game reaches a site or constructs that state.

The [PS2 JPEG test](resample/evidence.json) added seven sites and 19 pairs, with the five resampling kernels selected by component ratios. The release's in-memory image loader leaves stream callbacks disabled. Of the 48 PS2 sites still open, 45 require image I/O callback paths, two require audio callbacks and one requires a registered exit handler. The test does not supply function pointers for those paths.

## Xbox display and input

The [Cxbx display adapter](video/README.md) corrects the Xbox texture address mapping, unswizzles the guest texture, handles a stale texture stage and retains the framebuffer across equivalent allocations. The unmodified Neverball release displayed Easy 1 with the ball, course and coins. The [11 sampled replay frames](video/display.json) all differed, with 2,269 to 21,396 colors. The guest ball moved from Z = -1 to -14.99445. The menu, text and some materials are still wrong. The adapter is specific to the tested configuration. The measured run included diagnostic readbacks. A separate smoke run produced 93 scanouts. The last observer shutdown adjustment received a syntax check only.

The [controller experiment](controller/README.md) runs the same XBE separately in Unicorn with a pre-enumerated virtual Xbox controller. It delivered 93 reports from an SDL2 virtual stick through OHCI transfers, guest interrupts, deferred callbacks and the guest event loop. Opposite directions moved the ball in opposite directions. Generated C starting at the first server step matched [all 630 sampled float words](controller/frame-checks.json) and 225 physics callbacks across 90 ticks. It did not execute the USB stack or draw the screen in that comparison.

**Live input in the displayed Cxbx session remains open.** The guest XID list was empty and only six skipped endpoint-zero descriptors appeared. The [tested build](../gameplay/xbox/console/README.md) disables low-level USB and omits delivery at endpoint 2. The port 1 Duke was attached on the host. This revision routes controller input through high-level XInput. Its USB input handler returns a negative acknowledgment for endpoint 2. Resolving this in the displayed emulator needs an implementation of enumeration and report delivery. The environment lacks the supported Windows build toolchain for Cxbx and the firmware required by xemu. The displayed recording is autonomous. Neither a replay nor a second process running controller tests demonstrates a controller operating the visible session.

## Late module resolution

The emitted C provides `zrun_linked` for hosts with a trusted module lookup callback. The [sample resolver](lazy.py) loads additional code from the checked original image on a miss and caches it by guest address. It limits the number of additional modules to 16 by default. The C dispatcher checks module identity, ABI and target membership, preserves the call depth and instruction budget, and does not treat a guest address as a native function pointer. The default `zrun_at` has no resolver. Strict translation rules stay in force.

[The late dispatch test](late.py) uses a synthetic target assignment to one return instruction per image outside the first graph. The first miss triggers compilation. All 1,934 sites, including the original 1,506, passed. These target assignments never enter the evidence manifests. The test verifies the host mechanism given a valid target. It cannot identify the target chosen by a missing game object or device.

## Reproduce

Use the [pinned fixtures](../README.md#reproduce) and [gameplay dependencies](../gameplay/README.md#reproduce-the-generated-c-checks) on little-endian Linux. Set `fixtures` to the absolute input directory and `level` to the release's `Neverball/map-easy/easy.sol`. Use Python 3.11 or newer, Capstone 5.0.x, Unicorn 2.1.4, Pillow, an SDL2 library with virtual joystick support, Rust and a C11 compiler. Run in the repository root. Keep the memory snapshots and generated native code private.

```sh
set -e
b=benchmarks/console
p=$b/closure
d=$(mktemp -d)
z="$PWD/target/debug/zword-console"
cargo build --locked --bin zword-console
cargo test --locked --bin zword-console
python3 "$b/binding_test.py" "$z"
python3 "$b/module_test.py" "$z"
python3 "$b/conformance.py" "$z"
python3 "$p/link_test.py" "$z"
python3 "$p/ppc_ee/verify.py" "$fixtures" "$b/gameplay/checks.json" "$p/ppc_ee"
python3 "$p/audit.py" merge "$d/manifests"
python3 "$b/corpus.py" "$z" "$fixtures" "$d/build" -j 4 \
    --supplemental "$b/runtime/supplemental.json" --bindings "$d/manifests" --trace-sites
python3 "$b/services.py" "$fixtures" "$d/build" "$d/replay" --budget 65536
python3 "$p/late.py" "$z" "$fixtures" "$d/build" >"$d/late.json"
python3 "$p/audit.py" check "$fixtures" "$d/build" "$d/replay" "$d/late.json" >"$d/checks.json"
python3 "$p/differential.py" "$fixtures" "$d/build" >"$d/differential.json"
diff -u "$p/differential.json" "$d/differential.json"
python3 "$p/ledger.py" "$fixtures" "$d/build" >"$d/sites.csv"
diff -u "$p/late.json" "$d/late.json"
diff -u "$p/checks.json" "$d/checks.json"
diff -u "$p/sites.csv" "$d/sites.csv"
python3 "$b/power.py" --bin "$z" --cache "$fixtures/ppc" --linked
python3 "$b/ps2.py" "$z" "$fixtures/ps2" --linked
python3 "$b/xbox.py" "$z" "$fixtures/xbox" --linked
xbe="$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe"
python3 "$p/controller/xbox_controller.py" "$xbe" "$level" "$d/pad" \
    --bench "$b" --physics "$b/gameplay/physics" --snapshot "$d/private"
python3 "$p/controller/compare_controller.py" "$xbe" "$d/build/xbox.mod" \
    "$d/private" "$d/pad/controller.json" >"$d/pad.json"
diff -u "$p/controller/frame-checks.json" "$d/pad.json"
```

The merge consumes the previous observations, [PowerPC and EE tests](ppc_ee/README.md), [PS2 JPEG](resample/jpeg.py), Xbox controller, [font](font/README.md), [styled text and cleanup](styles/README.md), [PNG](png/README.md), [SDL](sdl/README.md), JPEG, table and object manifests. The PowerPC and EE controlled manifests already include their static subset. To regenerate the last three Xbox inputs, set `previous_build` to the 1,754-site build from the gameplay instructions. Rebuilding with the larger graph can change which slices qualify.

```sh
python3 "$p/resample/jpeg.py" "$p/ppc_ee" "$fixtures/ps2/source/demos/bin/dungeon_game.elf" "$d/resample"
diff -u "$p/resample/ps2.json" "$d/resample/ps2.json"
diff -u "$p/resample/evidence.json" "$d/resample/evidence.json"
python3 "$p/codec.py" "$xbe" "$d/jpeg"
python3 "$p/tables.py" "$xbe" "$previous_build" "$d/tables"
python3 "$p/object_slices.py" "$xbe" "$previous_build" "$d/objects"
for name in jpeg tables objects; do
    diff -ru "$p/$name" "$d/$name"
done
```

## Upstream integration

[Merge trials](integration.json) used the fork at [b2e43d6](https://github.com/mh0pe/zword/commit/b2e43d6eb55f7199986e0706dd4e89ffbb0118d7) and upstream [9b04013](https://github.com/sai2fast/zword/commit/9b04013f2ab58af864e59cea741462840e4b6b98). Before these changes, the fork was 62 commits ahead and two behind. A whole-branch merge conflicted in 15 paths, including the Cargo files, analysis and decompiler code.

Of 46 open PRs screened, 17 received isolated merge tests. [#169](https://github.com/sai2fast/zword/pull/169) retains jump tables in large noisy functions. [#202](https://github.com/sai2fast/zword/pull/202) preserves switch rows that match the default. They stacked cleanly in that order on the fork. Both conflict with the tested upstream main and neither modifies the console translator. The Windows CE MIPS and Cell VMX proposals also conflict and target different workloads. No PR was applied.

Keep the current performance and Thumb history. For upstream work, carry only `src/console`, `src/bin/zword-console.rs` and `benchmarks/console` onto a clean upstream checkout. This trial built successfully, passed all 29 console tests and passed the cross-module harness on all four platforms. No rebase was needed for the console work.
