# Console C translation and validation

`zword-console` translates a guest routine or shared code graph into C11 with explicit CPU state. The [latest callback checks](bindings/README.md) cover 3,934 recorded pairs across 1,818 of 2,117 sites. The [remaining 299 sites](bindings/remaining.csv) include external calls and empty slots. The [earlier four-platform gameplay checks](next/README.md) cover 3,533 recorded pairs, 549 remaining sites and a [calibrated Cxbx run](next/render/README.md). The [previous review and execution plan](gaps/README.md) covers 2,694 recorded pairs, 4,295 normal returns and [live Xbox gameplay with a compiled USB controller](gaps/xid/README.md). The [prior dispatch and Xbox results](closure/README.md) cover 2,134 recorded pairs, on-demand module loading, a visible Xbox replay and a separate virtual gamepad test. The earlier [gameplay traces and C benchmarks](gameplay/README.md) cover three visible interactive runs and Xbox replay plus headless physics, with 591 observed indirect bindings across the four releases. The [initial emulator runs](emulators/README.md) and [platform service replay](runtime/README.md) provide the previous baselines. The [strict coverage report](coverage/README.md) records independent translation, calling requirements and per-address results. The companion CLI does not change the interface to `zword decompile --emit-c`.

[Translator](../../src/console) · [Command line](../../src/bin/zword-console.rs) · [Current comparisons](coverage/comparisons.json) · [Original baseline](results.json)

## Original results before shared dispatch

The three source projects are [Wiicross 1.01](https://github.com/gameblabla/wiicross/releases/tag/1.01), [Neverball for nxdk](https://github.com/ZacharyLeahan/neverball-nxdk/releases/tag/v0.2.0-alpha.2) and [Dungeon Game](https://github.com/glampert/ps2-homebrew/tree/602441a6877a3136709d6320664340d52e3027a1/source/demos/dungeon_game). Scripts check input hashes. This repository includes no game images or generated game source.

| Platform | Title | Static candidates | C compiled | Share | Selected sites | Matched test cases |
|---|---|---:|---:|---:|---:|---:|
| GameCube | Wiicross | 918 | 268 | 29.2% | 6 | 152,732 |
| Wii | Wiicross | 1,183 | 325 | 27.5% | 6 | 152,732 |
| Original Xbox | Neverball | 3,494 | 1,046 | 29.9% | 6 | 384 |
| PS2 | Dungeon Game | 781 | 316 | 40.5% | 5 | 20,480 |
| Total | 4 builds | 6,376 | 1,955 | 30.7% | 23 | 326,328 |

**Baseline on the 17 complete-routine selections.** The original `zword decompile --emit-c` produced six compilable Xbox files, each marked partial. It emitted no C for the six Nintendo or five PS2 routines. The companion translator compiled and ran all 17 with explicit machine state. These are different C interfaces. The baseline comparison measures object generation only and skips the six inline regions. See [per-entry baseline results](baseline.json).

**What compiled.** Every candidate from the discovery rules below went through strict translation with a 512-node cap, including reachable direct callees. Each accepted translation generated a nonempty object file with GCC 13.3 at `-O0`. There were no compiler rejections after strict translation. At the original revision 4,421 entries were rejected before compilation. See [the rerun](coverage/README.md) for the current breakdown. Unmodeled instructions, unresolved indirect transfers and reaching the node limit can all occur in the same graph. A branch and its EE delay slot count as one node. The compiler can accept loops, functions with no return and dispatch paths that would fail at runtime. The `with_return` field counts compiled candidates with a return seen by the intraprocedural analysis, which stops at calls.

**How candidates were counted.** For Nintendo we used distinct relative branch-and-link destinations in DOL text other than the next address. Xbox used Capstone 5.0.9 linear disassembly and direct call destinations inside executable sections. PS2 used distinct defined, nonempty ELF function symbol addresses. Indirect-only functions can be absent. Embedded data, thunks and internal labels can produce extra candidates. Each population includes library code. Different compilers, symbols and discovery methods make these numbers build-specific. The initial 128-address sample per build is superseded by this census. Per-entry results can be regenerated with `coverage_sample.py`. The digest in the report covers each platform's entries serialized by Python with sorted keys and compact JSON separators.

**What ran.** The execution set was deliberately selected for identifiable source and controllable inputs. It contains 17 whole-routine instances and six bounded inline regions across the four binaries. It does not estimate the accuracy of all 1,955 compilable entries. All selected cases passed the listed checks. Repetition of inputs or logic across builds does not add independent functions.

- **GameCube and Wii.** Each build checked the game color converter with 131,072 vectors, two inferred libfat byte conversion helpers with 8,192 each, two inlined frame updates with 590 each and one inlined puzzle-completion decision with 4,096 boards. The board test observes which branch leaves the region. The two builds share code. Stripped DOL addresses are manually identified. The libfat reference is separately pinned. Original Nintendo machine code was not executed independently.
- **Xbox.** Six stripped matrix routine candidates were each checked on 64 trials against source compiled from the publisher's matching archive and guest execution under Unicorn 2.1.4. The checks cover 64 output bytes plus stack and frame-pointer restoration. Some functions, including identity initialization, produce the same output over repeated trials.
- **PS2.** Four routines use C++ method bodies extracted from the pinned source with small host layout adapters. The reference distance helper uses scalar arithmetic. One inline assembly remainder routine uses `fmodf` as its oracle with finite binary fractions and nonzero divisors. Each has 4,096 cases. Guest execution on EE hardware is unverified.

The stored wall times include process launch in a shared CPU Colab with a Rust development build, debug information disabled. They are single-run observations. The reference checks use optimized host code. No cross-tool speedup or complete game port follows from these results.

## Use

```sh
cargo build --locked --bin zword-console
z=target/debug/zword-console
"$z" ps2 fixtures/ps2/source/demos/bin/dungeon_game.elf 0x102430 --inspect
"$z" gamecube fixtures/ppc/gamecube.dol 0x800032a0 --strict > color.c
cc -std=c11 -O2 -ffp-contract=off -c color.c -o color.o
```

The generated function is `int zrun(CPU *s, u32 budget)`. Initialize a zeroed CPU, set its live input registers and provide a writable guest memory interval through `mem`, `base` and `size`. Populate any globals and stack slots the routine reads. Image bytes are used to translate code and resolve evidence. The generated file embeds no automatic runtime memory image. `zrun` starts at the selected address and stops on a top-level return or an explicitly supplied exit PC. Treat any fault as a failed comparison and discard the partial state. Budget exhaustion returns 2 and unmapped dispatch returns 3. A memory span outside the guest window raises fault 1. Architecture-specific helpers may also report faults.

- `--inspect` prints diagnostics only. Normal translation writes C to stdout and JSON to stderr. Check the exit status. `--strict` rejects gaps, truncation, required platform services and transfers without a proven destination. Speculative table entries remain dynamic. Without it, execution of a missing case faults. An unsupported entry never emits C.
- `--target` includes an additional dispatch destination. `--vtable` takes a guest address point at slot zero. The translator recognizes adjacent object, slot and call patterns, validates each candidate against the image and retains dynamic guest dispatch. Supply actual object and table bytes at runtime. Only observed slots are considered.
- `--stop-at` declares a successful exit before the PC executes. It is repeatable. This is useful for a source expression inlined into a larger routine. `--raw-base` selects a raw code fragment. `--rel-base` gives a Nintendo REL a load address.
- The C includes helpers for its architecture. Compile each translation separately. Link math support with `-lm`. Use an isolated build and execution environment for unfamiliar inputs.

### Shared guest dispatch

Pass `--entries pcs.txt --module-dir fresh-directory` for a shared module. Supply one decimal or hexadecimal guest PC per line. The CLI writes a JSON census to stdout and creates C units, a dispatcher and a shared header. Each translation unit covers a subset of guest PCs. Link the units together and call `zrun_at(CPU *,entry,budget)`. This mode has a separate 2,000,000-node ceiling. An over-limit graph is rejected. The per-routine `--limit` option applies to individual translations.

Each entry has a bit mask. Bit 1 denotes a missing operation or address, bit 2 a dynamic transfer and bit 4 a platform service. Zero means the graph can be built statically under the current CPU model. The mask propagates through direct and proven edges. A dynamic edge can reach more code or services at execution time. The `fixed_targets` map records constant destinations, `guarded_targets` records possible file-backed targets and `callback_loads` records a load PC, base register and byte displacement. The actual register or memory operand always wins. See [service behavior and replay limitations](coverage/README.md).

## Scope of the eight changes

| Work | Implemented | Remaining boundary |
|---|---|---|
| Calling conventions | Conservative live-in GPRs, writes common to all observed returns in a closed leaf, x86 prologue stack offsets and return cleanup | Register masks are conditional on the lifter and call graph. No proof of source types, argument count or non-leaf signatures. |
| Common C output | Explicit machine state, bounded dispatch, direct calls and guest returns for all four targets | Manual environment setup. No high-level reconstruction of source files. |
| Semantic checks | Differential source tests, Xbox emulator comparisons, defined-flag and state checks, raw conformance with undefined-behavior sanitizer | Selected observations. No universal equivalence proof. |
| Xbox | Native Zword XBE loader, integer/stack behavior, selected x87 and SSE operations, 371 kernel ordinal metadata entries | Kernel services, system calls, x87 precision/flags and SIMD coverage are incomplete. |
| Nintendo loading and arithmetic | DOL layout, selected REL relocations, integer and floating-point operations | Cross-module REL imports and unsupported operations fail explicitly. |
| Paired singles | Selected lane operations and quantized loads and stores with GQR scaling | Host rounding, FPSCR flags and exceptional values can differ. |
| PS2 | EE ELF and symbols, argument registers, delay slots, selected packed MMI and synchronous VU0 macro operations | Host binary32 approximates EE math. VU microprograms, asynchronous VU1 and hardware timing are outside the model. |
| C++ layout and dispatch | Field candidates, observed virtual slots, address-point resolution and bounded indirect dispatch | Register reuse can misidentify fields. No general inheritance, RTTI, source class or complete vtable recovery. |

## Comparison with upstream LeanNative

[Upstream x86-64 coverage](https://github.com/lfglabs-dev/lean-native/tree/07bd0faa51ddc63f005b31b05f3efc2033a89ff6/verification/machine-code/x86-64/coverage) contains 126 assembly cases. Its decoder accepted all 126, with 119 run against hardware in its own test. We assembled each expression in a separate padded ELF slot. The original Zword x86-64 graph and IR pipeline matched all 126 instruction lengths. Its first-instruction IR statuses were **40 exact and 86 opaque**. Exact is a label supplied by Zword. Equal lengths alone do not establish operand or semantic agreement. The upstream workload emphasizes wide vectors and includes operations outside the original Xbox ISA.

Separately, the new Xbox path replayed four compatible 32-bit forms (rotate, divide, XOR and load) using the published 32-state sequence per instruction. The observed state checksums and architecturally defined flags matched the model on all four rows. The test reconstructs the original harness's 64-bit observation layout for unchanged fields and compares the 32-bit results. This establishes limited overlap. It gives no coverage claim for PPC or R5900. The scripts use pinned public fixtures and require no private repository.

## Reproduce

Run from the repository root in a disposable Linux environment with Rust 1.98.1, Python 3, GCC/G++, GNU binutils and network access for the pinned public inputs. The fixture downloads stay outside the repository.

```sh
python3 -m pip install capstone==5.0.9 unicorn==2.1.4
export CARGO_PROFILE_DEV_DEBUG=0
cargo build --locked --bin zword --bin zword-console
cargo test --locked --bin zword-console
export ZWORD_CONSOLE="$PWD/target/debug/zword-console"
fixtures="$(mktemp -d)"
git clone https://github.com/glampert/ps2-homebrew.git "$fixtures/ps2"
git -C "$fixtures/ps2" checkout --detach 602441a6877a3136709d6320664340d52e3027a1
python3 benchmarks/console/ps2.py "$ZWORD_CONSOLE" "$fixtures/ps2"
python3 benchmarks/console/xbox.py "$ZWORD_CONSOLE" "$fixtures/xbox"
python3 benchmarks/console/power.py --bin "$ZWORD_CONSOLE" --cache "$fixtures/ppc"
python3 benchmarks/console/conformance.py "$ZWORD_CONSOLE"
python3 benchmarks/console/baseline.py target/debug/zword "$fixtures"
python3 benchmarks/console/native_probe.py
python3 benchmarks/console/lean_native.py
python3 benchmarks/console/coverage_sample.py "$ZWORD_CONSOLE" "$fixtures" --count 10000
```
