# Four-console gameplay and branch coverage

The four unmodified releases reached gameplay with generated C executing application logic. Each result below specifies the emulator services it used. No standalone generated build has completed a cold boot through gameplay and exit.

| Build | What ran in generated C | Independent checks | Execution boundary |
|---|---|---|---|
| [GameCube Wiicross](nintendo/gamecube-checks.json) | Level parsing, help, cursor, puzzle, software drawing | 38/38 state blocks, 38/38 framebuffers and 87/87 ordered indirect jumps matched Dolphin | Dolphin checkpoint after level selection, before level parsing. Recorded controller and timing values. |
| [Wii Wiicross](nintendo/wii-checks.json) | Same application path, including PowerPC integer conversion with NI enabled | 38/38 state blocks, 38/38 framebuffers and 87/87 ordered indirect jumps matched Dolphin | Same checkpoint boundary with the GameCube controller option. Native Wii Remote input is unverified. |
| [PS2 Dungeon Game](ps2/evidence.json) | Main loop, controller processing, movement, attack and drawing calls | 208/208 player samples, 8/8 sampled RGBA images and all generated transfer counts matched Play! | Play! runs boot, SDK, devices, graphics and remaining guest routines. One SDK texture-transfer jump has a different execution count. |
| [Xbox Neverball](xbox/play.json) | Runtime setup, game server, joystick setup, guest interrupt handlers, SDL input and server simulation | 93/93 USB deliveries and 93/93 bit-exact physics samples matched Unicorn with compiled Cxbx OHCI. Ordered transfers and device counts matched. | Game API with cached level geometry and a pre-enumerated controller. No menu navigation or 3D client in this generated run. |

The [Nintendo harness](nintendo/README.md) exercised correct and incorrect tile decisions. The [PS2 harness](ps2/README.md) exercised idle and move-and-attack inputs. The [Xbox harness](xbox/README.md) used centered and opposite-axis inputs. Its separate software renderer check compared 15 readbacks. No emulator snapshot, game assets, generated game source or guest binaries are included.

## Xbox performance

[Generated C timing](xbox/timing.json) shows a median 5.190 seconds for three input runs with binary search and 3.783 seconds with indexed dispatch. In a separate [optimization comparison](xbox/performance.json), recompiling 10 of 525 instruction objects and the dispatcher reduced median end-to-end API time from 3.693 to 1.526 seconds, a 2.42× speedup. Recompilation took 17.97 seconds. Every timed run had to match the reference. These experiments used a shared CPU host and their ratios should not be multiplied.

The [Cxbx clock and rendering run](render/clock.json) advanced 82.367 game seconds in 102.730 host seconds and collected five coins. Emulated time progressed at 80.18% of real time, while display throughput was only 2.06 frames per second. All 212 checked completed gameplay scanouts were nonblack. The HUD, text, shading and corners remain incorrect. The [visual controls](render/README.md) restored scenery with a separate profile that failed one axis of the movement check.

## Results by site

The [site ledger](sites.csv) lists each actual transfer instruction, operand and evidence source. [Checks](checks.json) records every unresolved PC, transfer counts and service output digests. A covered site has at least one concrete in-image destination. An observed destination does not establish exhaustiveness. Controlled tests start from real guest slots or table selectors and are counted separately from natural execution where possible.

| Platform | Instruction nodes | Previous 758 resolved | Newly exposed and resolved | Sites with targets | Open | Site and target pairs | Normal startup returns |
|---|---:|---:|---:|---:|---:|---:|---:|
| GameCube | 117,653 | 7 of 47 | 1 | 186 / 226 | 40 | 442 | 346 / 918 |
| Wii | 145,058 | 16 of 65 | 2 | 211 / 260 | 49 | 493 | 504 / 1,183 |
| PS2 | 46,141 | 0 of 48 | 0 | 93 / 141 | 48 | 167 | 573 / 781 |
| Xbox | 403,155 | 186 of 598 | 7 | 1,047 / 1,459 | 412 | 2,431 | 2,872 / 3,494 |
| Total | 712,007 | 209 of 758 | 10 | 1,537 / 2,086 | 549 | 3,533 | 4,295 / 6,376 |

Compared with the [prior review](../gaps/README.md), 840 new pairs were added and one PS2 observation was withdrawn. A Play! cache keyed only by code bytes reported two identical startup tails at one address. The [new trace](ps2/README.md) and guest loads distinguish both calls. The erroneous target is absent from the current manifest. No previously covered site lost coverage.

The original 1,506-site list has 525 remaining. It overlaps this ledger. All four generated graphs had zero unsupported instruction nodes in the selected code. Every recorded pair passed a live-operand replay. The synthetic dispatch tests exercised two controlled destinations at every site. Each site also passed [late lookup](late.json). Neither test creates coverage evidence. Default and startup service logs matched their earlier digests, including 2,081 non-returning startup entries. The [existing entry classifications](../gaps/entries.csv) still apply. All [326,328 source checks](source-checks.json) passed across 23 selected functions and regions. The benchmark does not establish behavioral equivalence for all 6,376 entries.

## What remains

- Xbox has 412 open sites. The [13 kernel ordinal loads](xbox/tables/imports.json) were independently executed through their external addresses and remain outside the in-image metric. Of the other 399, 251 are register calls, 142 are memory calls and six are jumps. The next evidence needed is actual object setup and lifetime data across video, filesystem and decoder paths. See the [controller and graphics report](render/README.md) for the separate live emulator results.
- Of 89 open PowerPC sites, two [physical RFI transitions](boot.json) are verified in another address domain. Six loader transfers refer to external code and four lifecycle walks saw empty lists. The remaining sites need additional live registrations. Empty slots at level load cannot rule out later installation.
- All 48 PS2 sites remain open. The [guest guard audit](../gaps/ps2/README.md) identifies 43 memory-mode decoder bypasses, two APIs that require a supplied callback table, two unregistered audio slots and an empty exit list. None fired in either input script. No target was assigned by assumption.

## Reproduction

For the exact historical profiles below use revision `6235c4b0d2acd8bf835087cb56ea882d24daf929`. The [current callback tests](../bindings/README.md) verify the new register resolver and the single changed Xbox startup case.

To check the committed evidence without the guest images, run `python3 benchmarks/console/next/verify_results.py` and `python3 benchmarks/console/next/render/test_render.py`. The latter also requires a C compiler and GNU patch.

Use the [pinned releases](../README.md) on Linux and an empty scratch directory. Run from the repository root with absolute paths for `fixtures` and `scratch`. The tested incremental builds reused only byte-identical C sources and replay headers. These commands use a clean build. The [Xbox](xbox/README.md), [Nintendo](nintendo/README.md), [PS2](ps2/README.md) and [Cxbx](render/README.md) guides cover each separate gameplay experiment.

```sh
set -eu
b="$PWD/benchmarks/console"
n="$b/next"
z="$PWD/target/debug/zword-console"
cargo build --locked --bin zword-console
cargo test --locked --bin zword-console
for t in binding_test module_test conformance closure/link_test; do
    python3 "$b/$t.py" "$z"
done
python3 "$n/report.py" merge "$scratch/combined"
python3 "$b/corpus.py" "$z" "$fixtures" "$scratch/build" -j 4 \
    --supplemental "$scratch/combined/supplemental.json" --bindings "$scratch/combined" --trace-sites
python3 "$b/services.py" "$fixtures" "$scratch/build" "$scratch/control" --budget 65536
python3 "$b/services.py" "$fixtures" "$scratch/build" "$scratch/startup" --budget 65536 --startup
python3 "$b/closure/late.py" "$z" "$fixtures" "$scratch/build" >"$scratch/late.json"
python3 "$b/gaps/boot.py" "$z" "$fixtures" "$scratch/build" >"$scratch/boot.json"
python3 "$n/report.py" check "$fixtures" "$scratch/build" "$scratch/control" \
    "$scratch/startup" "$scratch/late.json" "$scratch/report"
cmp "$n/sites.csv" "$scratch/report/sites.csv"
cmp "$n/checks.json" "$scratch/report/checks.json"
python3 "$n/xbox/check_slices.py" "$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe" "$scratch/build"
python3 "$b/power.py" --bin "$z" --cache "$fixtures/ppc" --linked >"$scratch/power.log"
python3 "$b/ps2.py" "$z" "$fixtures/ps2" --linked >"$scratch/ps2.log"
python3 "$b/xbox.py" "$z" "$fixtures/xbox" --linked >"$scratch/xbox.log"
python3 "$n/source_checks.py" "$scratch/power.log" "$scratch/ps2.log" "$scratch/xbox.log"
```
