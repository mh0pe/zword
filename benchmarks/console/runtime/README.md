# Platform services and concrete indirect transfers

With a budget of 65,536 instructions per entry, **4,085 of 6,376** probes returned normally with platform services and initialized runtime state, compared with **3,516** in the unbound control. Each pair used the same generated C, entry address, image and instruction budget. Among the 4,421 entries rejected in the original strict census, normal returns rose from 2,022 to 2,590. Of the 3,868 entries still requiring a service or a dynamic edge in the previous census, 2,276 returned, up from 1,714.

| Platform and per-entry data | Entries | Control returns | Profile returns | Remaining service stops | Observed call pairs | All observed pairs | Sites exercised |
|---|---:|---:|---:|---:|---:|---:|---:|
| [GameCube](gamecube-entries.csv) | 918 | 288 | 301 | 0 | 11 | 19 | 15 / 180 |
| [Wii](wii-entries.csv) | 1,183 | 344 | 358 | 0 | 13 | 21 | 16 / 185 |
| [Xbox](xbox-entries.csv) | 3,494 | 2,390 | 2,859 | 103 | 185 | 261 | 73 / 1,155 |
| [PS2](ps2-entries.csv) | 781 | 494 | 567 | 76 | 22 | 36 | 23 / 141 |
| **All** | **6,376** | **3,516** | **4,085** | **179** | **231** | **337** | **127 / 1,661** |

The [extended results](summary.json) include all outcome transitions. At the [original 4,096-instruction budget](summary-4096.json), the control reproduced all original status codes and final PCs. The profiles increased normal returns from 3,488 to 3,787 and reduced service stops from 928 to 173. Extending the budget lets additional paths reach service calls. The service totals cover the selected calls, arguments and state. They cannot establish compatibility with arbitrary games.

## What was recovered

Every one of the **337** observed, executable site and destination pairs entered a translated instruction in the final replay. Two extended replays produced byte-identical event logs. There were 231 indirect call pairs at 74 call sites and 106 indirect jump pairs at 53 other sites. At 142 pairs, an independently identified table slot matched the guest load and target. Examples from the [witnesses](witnesses.csv) include the following.

| Platform | Observed site | Concrete destinations | Context |
|---|---|---|---|
| GameCube | `0x80010310` | `0x80026444`, `0x800264bc`, `0x80026524` | Three SD adapter interfaces |
| Wii | `0x800129b0` | `0x8003c02c`, `0x8003c09c`, `0x8003c920`, `0x8003e540` | Two adapters, internal SD and USB |
| Xbox | `0x32196` | Includes `0x12160` and `0x120a0` | Neverball state leave handlers |
| PS2 | `0x122dc4` | `0x1196a0`, `0x11a510` | Third-person and first-person camera updates |

The release inputs are Wiicross 1.01 on both Nintendo platforms, Neverball for nxdk and Dungeon Game. The benchmark runs 6,376 isolated entry probes and 333 additional input contexts. The latter exercise device, game-state and camera dispatch. They are excluded from the return counts in the table. Of those 333 additional cases, 288 returned, 22 reached the budget, 12 stopped on memory access and 11 reached unavailable PCs. In total, 139 null and four out-of-text indirect attempts were excluded from the manifests. The code was executed on a host using synthetic guest inputs. This is not a recording of gameplay.

The remaining 1,534 dynamic sites have no observed executable destination under these inputs. In the original population, the 2,291 non-returning profiles include 1,692 memory faults, 157 budget stops, 134 missing PCs, 179 service stops, 80 explicit exits or firmware transfers and 49 other traps or faults. Execution alone does not establish source equivalence or change the [strict translation count](../coverage/README.md). External device state, valid arguments, operating system resources and more realistic input sequences remain important.

## Verification

The shared graphs compile 618,683 instruction nodes with zero reachable decode gaps in this corpus. The separate dispatcher checks exercise two supplied destinations per site. All 3,322 injected transfers passed and are excluded from runtime observations. The 29 Rust tests passed, as did the C service tests under AddressSanitizer and UndefinedBehaviorSanitizer. The binding test rejects mismatched images, platforms, kinds and invalid addresses. It exercises two recorded destinations, an unseen compiled destination and a missing PC.

The [comparison receipt](checks.json) records 326,328 passing source and emulator comparisons on selected functions and regions. The 17 complete routines use smaller strict linked modules. Six inline regions use explicit stop PCs. These tests do not validate every service or indirect target. The repository omits the game binaries, memory snapshots and generated game C.

## Enabling services

Generated C keeps the service hook unset by default. A host including a generated module can opt into the profile matching that architecture. For example, this sets up an Xbox image already mapped at guest address zero in 32 MiB. Choose disjoint arenas for the actual image, stack and runtime. Keep the state alive for the duration of the replay.

```c
#define Z_CONSOLE_SERVICES 1
#include "replay.h"

int replay(u8 *ram, u32 entry) {
    CPU cpu = {.mem=ram, .size=32u<<20, .flags=2, .x87_control=0x37f};
    cpu.r[4] = cpu.size-4096;
    ZXbox os = {.vm_base=0x800000, .vm_bytes=0x800000,
                .heap_base=0x1000000, .heap_bytes=0x400000, .heap_physical=0x1000000};
    zx_bind(&cpu, &os);
    return zrun_at(&cpu, entry, 65536);
}
```

All object files and the host must use the same newly generated CPU layout. [profile.c](../profile.c) shows the complete fixture setup. A caller may still supply its own service implementation. No guest pointer becomes a host function pointer.

| Platform | Implemented behavior | Limits |
|---|---|---|
| GameCube and Wii | `zp_bind` handles checked libogc synchronization, cache invalidation, selected HID, L2, decrementer and performance register operations. | Single CPU with coherent RAM. The host supplies the original bytes and text ranges. Unknown vectors, changed code, active counters, DMA and unsupported mode changes stop. |
| Xbox | `zx_bind` implements bounded virtual and contiguous memory, guest handles, waitable objects, critical sections, virtual time, RAM files, selected settings, interrupt registration, firmware exit and configured CPU register values. | One thread. No host files or hardware reads. An infinite wait without a ready object, a foreign handle or an unseeded register cannot silently succeed. |
| PS2 | `ze_bind` models startup, heap and thread state, semaphores, INTC and DMAC chains, selected cache operations, bounded direct EE to IOP copies, a frozen timer sample and supplied VU samples. | No event scheduler, GS emulation or general IOP execution. VU samples must match the instruction PC. The host must validate code on instruction cache invalidation. |

The optional `CPU.trace` callbacks observe 32-bit reads and indirect transfer attempts. The host can query registered interrupt handlers with `ze_handler` and `zx_interrupt_target`. Registration alone does not count as executed code. A guest exit, thread exit or firmware transfer terminates with a separate result (15, 16 or 17). Code 10 means the service could not complete in the supplied state.

## Binding evidence

`--bindings file.json` accepts a version 1 manifest containing the platform, the SHA-256 digest of the input file and numeric `site`, `target` and `kind` records. The CLI verifies the transfer kind and file-backed executable bytes. REL relocation is unsupported. Observations add candidates to the shared graph. They do not replace register values, freeze one destination, resolve a missing service or satisfy `--strict`. Unseen targets can still execute if their PC is present. A missing PC stops dispatch.

[Witnesses](witnesses.csv) give one replay context per pair. `entered` requires the target to exist in the generated node set and excludes a last transfer that ran out of budget at the destination. `outer_rc` describes the enclosing probe. The final PC of a failing probe may be much later than the callback itself.

* `disc-interface` uses the DOL's tagged device tables and actual libfat calls. All seven mount attempts entered their startup callbacks, then hit unsupported hardware access.
* `camera-vtable` uses guest camera constructors and the resulting vptr with a matching load and displacement. The world or player fixture provides object pointers in scratch RAM. The world is empty.
* `state-table` uses text-referenced Neverball state records matching the source layout. Guest `init_state` installs the record and the guest input or transition routine chooses the destination.
* `matched-load` correlates the observed word with a load site identified during lifting. `memory-operand` is a load at the instruction. `value-match` is a recent equal word with uncertain provenance. `register` has no matching load. These labels describe the evidence for the slot, independently of the actual observed destination.

The Xbox host initializes guest TLS, the runtime list and four startup mutexes with the pinned image layout and release functions. It maps the standard streams to separate 1 MiB RAM files. The EE profile reserves scratch space above its heap and sets a frozen T2 count. The Wii profile enables HID4 access. Each test uses private writable memory and fresh service state. The separate injected dispatch tests never feed the manifests.

## Reproduce

Use the [fixture setup](../README.md#reproduce). Only run generated native code from trusted inputs. All commands below run from the repository root on Linux. Supply fresh output paths. The supplemental list preserves the 62 additional destinations from the preceding [coverage run](../coverage/README.md) without adding them to the candidate count.

```sh
set -e
export ZWORD_CONSOLE="$PWD/target/debug/zword-console"
bench=benchmarks/console
d=$(mktemp -d)
cargo test --locked --bin zword-console
cargo build --locked --bin zword-console
python3 "$bench/binding_test.py" "$ZWORD_CONSOLE"
python3 "$bench/module_test.py" "$ZWORD_CONSOLE"
python3 "$bench/conformance.py" "$ZWORD_CONSOLE"
python3 "$bench/corpus.py" "$ZWORD_CONSOLE" "$fixtures" "$d/bound" \
    --supplemental "$bench/runtime/supplemental.json" --bindings "$bench/runtime" -j 7
python3 "$bench/services.py" "$fixtures" "$d/bound" "$d/short"
python3 "$bench/services.py" "$fixtures" "$d/bound" "$d/extended" --budget 65536 --check
for k in gamecube wii ps2 xbox; do
    cmp "$d/extended/$k.json" "$bench/runtime/$k.json"
done
python3 "$bench/power.py" --bin "$ZWORD_CONSOLE" --cache "$fixtures/ppc" --linked
python3 "$bench/xbox.py" "$ZWORD_CONSOLE" "$fixtures/xbox" --linked
python3 "$bench/ps2.py" "$ZWORD_CONSOLE" "$fixtures/ps2" --linked
```

To discover bindings from scratch on these fixtures, omit `--bindings` on the first corpus build. Run `services.py` without `--check` and use its output directory as the next build's `--bindings` argument. Repeat with fresh directories until the extended replay passes `--check`. This establishes stability for the tested inputs only. The shorter probe exercises a subset of the targets, so it can report unused bindings.

[GameCube manifest](gamecube.json) · [Wii manifest](wii.json) · [Xbox manifest](xbox.json) · [PS2 manifest](ps2.json) · [Checks](checks.json)
