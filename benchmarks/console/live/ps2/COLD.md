# Dungeon Game from the release entry

The [full run](cold.json) starts at the ELF entry `0x1000d8`. Each process starts with a new home directory. The game takes its own startup path through the constructors, memory image loader, menu and level selection. Controller input enters through libretro. The runner supplies no saved state, game pointers or level calls. It checks the original file's SHA-256 and compares the loaded text at entry, main and every update.

## Observed gameplay

Both control scripts selected the dungeon. At the same completed draw boundary, all 68,499 ordered non-return indirect transfers matched Play! on site, target and update number. All came from generated C in the test process. The earlier [mixed result](boundary.json) had 47,523 in generated C. The attack script moved the player from X/Z 30/10 at update 600 to 28.794252/7.711896 at 720. Animation 2 appeared by update 730 and the attack bit was set at 735. Idle stayed at 30/10 with no attack.

| Script | Generated steps | Completed draws | Transfers | Matching player samples | Matching RGBA captures |
|---|---:|---:|---:|---:|---:|
| Move and attack | 941,790,447 | 779 | 34,225 | 104/104 | 30/30 |
| Idle | 982,970,528 | 779 | 34,274 | 104/104 | 30/30 |

Step counts include one step per branch with its delay slot. Player fields are stored in X, Y, Z, animation and attacking order. Each 640 × 448 capture was compared byte for byte at video callbacks 1 through 4 and every thirtieth callback through 780. The four gameplay frames per script in the previous comparison also matched their prior hashes. The comparison covers the sampled frames. Process times include instrumentation, software rendering and contention on a shared CPU.

## Execution boundary

The host dispatches every EE block in `[0x100000, 0x135de0)` through the generated C module. It rejects a straddling block, a missing PC, any guest fault or an uncommitted transfer. Play! still loads the ELF, schedules the EE, handles system calls, services devices and renders the frames. This tests cold startup of the application inside Play!. It does not emulate a console power cycle or validate physical hardware.

* The [bridge](cold.inc) forwards the syscall EPC and delegates exception handling to Play!. It maps kernel RAM aliases and translates the address used for a cache tag lookup without rewriting the base register.
* [Vector status](vu_status.h) handles a narrow sequence that clears sticky flags, subtracts vectors with stable source registers, waits for the pipeline and reads status. It rejects unsupported sequences. The helper models the zero and sign bits used by clipping. It assumes straight-line execution of that sequence and finite binary32 differences. It is not a general VU pipeline model.
* The EE division helper returns finite signed saturation on a zero or subnormal divisor. The camera path at `0x134c94` previously faulted. As in the [reference](../../gameplay/play/), both engines use delayed GS FINISH and nearest rounding at the draw block `0x12c468`. The [vertex count test](test_draw.c) checks the difference between 119 vertices with truncation and 120 with nearest for the same 2,880-byte payload.

## Callback scope

[The graph walk](reach.py) decodes branch destinations from the pinned ELF and checks the generated PC list. It reads the 1,307 checked branch outcomes in the generated C and compares them to the module graph. Ordinary calls can return. Indirect jumps and calls use the 167 recorded pairs at 93 sites. Delay slots execute with their branch. The guarded walks impose the [46 audited successors](../../bindings/ps2/). The walk reads files only. It does not force any branch in the gameplay test.

| [Starting PCs](reach.json) | Reachable nodes | Optional sites reachable |
|---|---:|---:|
| ELF entry | 37,384 | 37 |
| ELF entry with audited guard outcomes | 36,831 | 0 |
| ELF entry and the 13 routines with guards | 37,623 | 46 |
| Same roots with audited guard outcomes | 36,953 | 0 |
| All roots including both public callback APIs, unrestricted guards | 37,855 | 48 |

A second walk includes 14 additional candidate edges beyond the 167 observed pairs. Those edges add 92 nodes to each guarded walk. None of the 48 optional sites becomes reachable. The extra candidate edges stay outside the observed pair count.

All 48 are reachable under the positive control. The graph result is conditional on the recorded edge set, normal returns, the specified roots and the guarded state. An external caller, new registration or different reader may change the result. The game graph retains 93 of 141 sites with concrete destinations. [The enabled-path checks](cold_callbacks.json) bind the existing 96 controlled dispatch trials and 745 decoder cases to the module used here. No test pointer becomes a game target.

## Reproduction

Build the [console module](../README.md) from this branch and use the [pinned Play! checkout, libretro header and core](../../gameplay/play/README.md). Run in a fresh working directory with those inputs. Use absolute paths for `console`, `fixtures`, `build` and the pinned homebrew source checkout `source`. The checks require GNU readelf, a C/C++ compiler and the Python dependencies from the [callback tests](README.md).

~~~sh
set -eu
here="$console/live/ps2"
elf="$fixtures/ps2/source/demos/bin/dungeon_game.elf"
mod="$build/ps2.mod"
python3 -B "$here/boundary.py" "$elf" "$mod" --cold-boot --jobs 2 >cold.json
python3 -B "$here/reach.py" "$elf" "$mod" >reach.json
python3 -B "$here/callers.py" "$elf" "$mod" >callers.json
python3 -B "$here/reader.py" "$elf" "$mod" "$source" >reader.json
python3 -B "$here/decode.py" "$elf" "$mod" "$source" >decode.json
python3 -B "$here/audit_cold.py" "$mod" >cold_callbacks.json
cc -std=c11 -DGUEST -I"$mod" "$here/test_div.c" "$mod/guest.so" -lm -o test_div
cc -std=c11 -I"$mod" "$here/test_draw.c" "$mod/guest.so" -lm -o test_draw
cc -std=c11 -I"$mod" "$here/test_vector.c" "$mod/guest.so" -lm -o test_vector
./test_div
./test_draw
./test_vector "$elf"
~~~

The full run allows 1,200 seconds per process. Use `--check-only` to revalidate the retained logs, frames and linked host. The default mixed mode still uses its 420-second limit. Host hashes include the linked module path. Only source, tests, counts, state samples and digests are committed.

For offline regression tests run the following from the repository root.

~~~sh
set -eu
here=benchmarks/console/live/ps2
python3 -B "$here/test_ps2.py"
python3 -B "$here/test_cold.py"
python3 -B benchmarks/console/live/join.py ps2
for test in test_status test_div; do
    cc -std=c11 -O2 -Wall -Wextra -Werror -Isrc/console "$here/$test.c" -lm -o "/tmp/$test"
    "/tmp/$test"
done
~~~
