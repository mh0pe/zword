# Wii callback review

[The review](review.json) covers all 39 sites still lacking a destination inside the DOL. The [Unicorn run](checks.json) confirms 2 loader transfers, one physical exception return and 36 conditional cases. Branches into the loader stop at the entry address. This test does not execute the loader.

The [initialization checks](../ppc/initializers.py) cover 9 sites with audio and control objects, USB owners and channels. They begin with nonzero storage, give the guest an allocation and run the original initialization instructions before testing the field. These are controlled object lifetimes. They establish which methods are absent for those inputs. They do not imply the callbacks can never be registered.

[Generated C](branches.json) matched Unicorn on 58 branch observations associated with 36 sites, including the external loader transfers. Each comparison checks the next PC, condition register, count register and link register. One preceding Wii guard at `0x80027ce4` was outside the main module. The comparison translates it separately from the same DOL and checks both exit addresses. The constructor sentinel, empty destructor list and physical exception each use separate guest checks. [Graph verification](graph.json) compares all indirect instructions and every previously recorded destination on this platform.

From the repository root, use an existing [build](../) and the pinned release.

~~~sh
p=benchmarks/console/live
python3 -B "$p/join.py" wii
python3 -B "$p/ppc/inspect_sites.py" "$fixtures/ppc" wii | cmp - "$p/wii/checks.json"
python3 -B "$p/ppc/branches.py" "$fixtures/ppc" "$build" wii | cmp - "$p/wii/branches.json"
python3 -B "$p/verify_graph.py" wii "$fixtures" "$build" | cmp - "$p/wii/graph.json"
~~~

## Release-entry gameplay

[The cold run](cold.json) starts at the original DOL entry `0x80004000` in a fresh 24 MiB MEM1 allocation. Only DOL sections populate RAM. The PowerPC register file starts empty except for the initial machine state and Wii-specific HID4 where applicable. Generated code enters physical mode at `0xc930`, programs segment and BAT registers, resumes at `0x8000cd74` and creates the libogc main thread. The host switches to the context built by the guest. The guest follows its thread callback to main, traverses menus, decodes artwork and presents 38 gameplay frames. The menu sequence selects the GameCube controller in Wii options and verifies the resulting input mode in guest RAM. The Wii Remote is disconnected.

The [runner](cold.c) provides synchronous platform services. It handles selected system initialization ranges, restricted register writes, scheduling, memory allocation, bulk memory operations, time, absent storage, video setup, clears, retraces and raw pad reports. It mutes audio and does not offer auxiliary threads. It does not model asynchronous interrupts, exact hardware timing, saves, puzzle completion or exit. Guest text and the release file are checked after execution. Neither checkpoints nor expected game states are loaded into the runner.

The controller service delivers only a four-port PAD_Read report. Generated PAD_ScanPads code compares the current button mask with the previous one. Its getters read pressed at byte offset 10, held at 12 and released at 8. A separate [controller test](../ppc/test_pad.c) traverses every 16-bit report word once in an odd-stride sequence and checks 196,608 getter results. This checks a sequence of 65,536 transitions, a subset of all possible pairs of consecutive reports.

The [verifier](cold.py) compares all cursor, error, fill and mark-count changes plus the ordered 87 puzzle switch destinations with the [Dolphin-backed reference](../../finish/ppc/wii-play.json). It rejects a blank or static display and checks that every reported transfer agrees with the execution counters for the 39 prior sites. Framebuffer and cell sequence digests support comparison with the other platform. The stored Dolphin report combines clock-dependent state, addresses and pixels into one digest. This cold run has a separate clock and allocator. It does not claim byte-level framebuffer identity with Dolphin.

This run executed 1,209,856,617 translated instructions. It produced 31 distinct images over 38 gameplay presentations and matched all 16 observed board changes. The last action filled cell (4, 4) at frame 34, leaving two errors, one filled cell and 63 marks. The GameCube and Wii runs have identical digests for the 38 ordered framebuffers and the 38 blocks of 225 puzzle cells. Their larger state blocks contain platform-specific values and are compared separately.

### Dispatch evidence

[Ten additional jump targets](wii.json) occur at three previously bound sites during startup, adding 45 translated instructions. The cold runner checks each pair against its live transfer stream. The site count stays unchanged. A [separate comparison](switches.json) exercises 43 selectors across the three jump tables. Unicorn and the generated code both compute the targets from the original table bytes. These controlled tests cover all ten additions. Other table entries remain separate from the observed gameplay evidence. [The complete path comparison](paths.json) separately checks all 39 original review rows in controlled runs against Unicorn. It checks each visited PC in order, final GPRs, PC, LR, CTR, CR and MSR, plus the contents of touched pages. The physical transition occurs in the cold run. The external loaders and remaining conditional slots retain their original classifications. A skipped guard establishes the observed path only.

### Reproduction

Use a fresh [combined module build](../README.md) with this branch checked out. Run from the repository root with a C11 compiler, the pinned DOL under `$fixtures/ppc`, and Unicorn 2.1.4. Inputs are never written by the benchmark. Keep game images, raw frames, translated game code and module binaries private.

~~~sh
set -eu
p=benchmarks/console/live
z=target/debug/zword-console
k=wii
tmp=$(mktemp -d)
python3 -B "$p/ppc/paths.py" "$z" "$build/$k.mod" "$fixtures/ppc" "$k" >"$tmp/paths.json"
cmp "$tmp/paths.json" "$p/$k/paths.json"
python3 -B "$p/ppc/switches.py" "$k" "$z" "$fixtures/ppc/$k.dol" "$build/$k.mod" >"$tmp/switches.json"
cmp "$tmp/switches.json" "$p/$k/switches.json"
python3 -B "$p/verify_graph.py" "$k" "$fixtures" "$build" >"$tmp/graph.json"
cmp "$tmp/graph.json" "$p/$k/graph.json"
touch "$tmp/guards.h"
cc -std=c11 -O2 -DWII=1 -I"$tmp" -I"$build/$k.mod" "$p/ppc/test_pad.c" \
  "$build/$k.mod/guest.so" -ldl -lm -o "$tmp/pad"
"$tmp/pad"
python3 -B "$p/$k/cold.py" "$z" "$fixtures/ppc/$k.dol" "$build/$k.mod" "$tmp/cold.json"
python3 -B "$p/ppc/check_cold.py" "$k" --report "$tmp/cold.json"
python3 -B "$p/ppc/test_cold.py"
~~~

With both branches present, run `python3 -B benchmarks/console/live/ppc/check_cold.py both` to compare the stored cell and framebuffer digests across the two platforms.
