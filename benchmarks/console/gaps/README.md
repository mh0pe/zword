# Console gap review and execution plan

The [new Xbox build and controller test](xid/README.md) reached active play from a cold launch under Wine. The emulator displayed the level and the ball moved on two axes. The linked C tests exercise routines and control transfers. No end-to-end generated C build has yet reproduced the four games.

## What changed

The [prior ledger](../closure/sites.csv) contained 1,934 sites, including 958 with no observed target. The new probes recovered 309 of those 958. Following additional code added 142 sites, of which 33 already have a recorded target. The new total is **758 open sites**, comprising 649 carried over and 109 newly exposed. On the original [1,506-site list](../gameplay/checks.json), 911 have at least one destination and 595 still lack one. These populations overlap.

| Image | Prior holes filled | Open on original list | With a target / current sites | Current open | Distinct pairs | Prior → startup returns / roots | Source checks |
|---|---:|---:|---:|---:|---:|---:|---:|
| GameCube Wiicross | 73 / 109 | 36 | 178 / 225 | 47 | 427 | 301 → 346 / 918 | 152,732 |
| Wii Wiicross | 53 / 111 | 58 | 193 / 258 | 65 | 461 | 358 → 504 / 1,183 | 152,732 |
| PS2 Dungeon Game | 0 / 48 | 48 | 93 / 141 | 48 | 168 | 567 → 573 / 781 | 20,480 |
| Xbox Neverball | 183 / 690 | 453 | 854 / 1,452 | 598 | 1,638 | 2,865 → 2,872 / 3,494 | 384 |
| **Total** | **309 / 958** | **595** | **1,318 / 2,076** | **758** | **2,694** | **4,091 → 4,295 / 6,376** | **326,328** |

[All sites](sites.csv) · [Entry failures and changes](entries.csv) · [Checks by platform](checks.json) · [Module lookup](late.json) · [Physical boot](boot.json) · [Matched source results](../closure/source-checks.json)

A site is an indirect guest instruction. A pair includes its target and transfer kind. Additional destinations remain possible even for a site with a recorded target. Filter the site ledger on empty `recorded_targets` to get the work queue. Narrow to `initial_status=open` for the original outstanding cohort. The guest tests include controlled input objects and slices, as well as full routines. The 1,197 pairs seen only in controlled slices, table probes and dispatch contexts are counted separately in the JSON. No synthetic destination enters the manifests.

* All 698,775 nodes in the four generated graphs compiled without a reported instruction gap after adding Xbox `EMMS` at the newly reached path through 0x1a58a8. This instruction empties the x87 tags and preserves TOP, status, control and data. The conformance fixture starts with all slots occupied. The count excludes the separate physical boot modules and says nothing about undiscovered code.
* Generated C passed 2,694 recorded operand replays, 4,152 injected dispatch checks and 2,076 lookup trials with one first-use compilation per platform. An independent Unicorn comparison passed 4,770 cases, one controlled transfer per site plus the recorded pairs. It checks the selected integer, link, stack and delay-slot effects. The 309 EE cases include 11 delay-slot stores. Whole-function equivalence remains unverified.
* The 23 linked source selections passed again, reproducing the previous per-routine counts and checked digests. The Xbox DMA experiment separately reproduced 630 float words over 90 physics ticks. Neither test reports native game throughput.
* Each fixed entry runs with a 65,536-instruction budget. The original profile reproduced all four previous service log hashes. The startup profile seeds the Nintendo small-data registers and EE global pointer from the actual startup instructions, cross-checks EE ELF register metadata and uses a Pentium III CPUID model for Xbox. The PS2 replay models a frozen timer, DMA status and an idle SIF0 listener. All 4,091 previous normal returns stayed normal. Another 204 returned normally. The profile entered 348 previously recorded pairs, with no additional bindings or missing compiled destinations. These counts include library and out-of-context entries. A normal return alone does not demonstrate correct outputs.

## Parallel execution and remaining work

The work was divided into controller and renderer integration, callback recovery, platform services, and independent validation. The priorities below use a fresh guest instance for each trial. Keep the original images, root lists and old controls fixed. Execute new paths using guest-created objects. Track unsupported, inactive, external and unobserved cases separately. Do not count a guessed pointer, a skipped path or an injected test transfer as observed.

| Area | Executed in this pass | Next action and acceptance test |
|---|---|---|
| Xbox display and input | Built port 1 Duke support, restored root-port connection after power cycling, tested cold boot, delivered both interrupt and control packets and retired unused GL resources. | Compare text, HUD, material and lighting output with a reference renderer. Repeat with a physical pad, disconnect and reconnect, and measure frame pacing on a GPU. Verify gameplay, release events and bounded memory across longer sessions. |
| Xbox code | Exercised [SDL software rendering](renderer/README.md), [archive loading](archive/README.md), [font containers](containers/README.md) and [hinting](hinting/README.md). Added 397 pairs and 183 targets on the old list. The weight-750 shared-point encoding disagreed with FontTools. Equivalent private points matched exactly. | Of 598 open sites, 453 are other calls, 132 jumps and 13 guarded kernel imports. Trace live object creation, registration and switches across real level, menu, storage and shutdown paths. Separate external imports from in-image destinations. Validate each new site with live operands and independent replay. Preserve the shared-point discrepancy as a regression case. |
| GameCube and Wii | [Controlled guest runs](ppc/README.md) exercised streams, filesystem interfaces, decoders and dispatch objects. Two generated C boot tests entered physical MEM1 through RFI, executed 53 and 76 instructions and returned at their original cached PCs. Wrong mode, stale code and mismatched BAT data were rejected. | The open set contains 101 BCTRL, 9 BCTR and 2 RFI. Keep both verified physical transitions separate from the ordinary text-domain ledger. Six external loader cases and four empty lifecycle walks also need separate treatment. For the remaining 100, collect actual registrations and interrupt state during startup, save, reset and shutdown. Require the guest’s CTR, SRR or loader mapping plus a matching fetch. |
| PS2 callbacks | [Inspected all 48 JALR sites](ps2/README.md). The release uses memory input, which disables 43 stream paths. Two APIs require a supplied callback table. Two audio slots start unregistered. The exit list is empty. | Trace IOP initialization, audio registration, texture loading and teardown. Require a guest registration or supplied table and the actual JALR plus delay slot. Keep inactive cases open unless reachability is separately proven. |
| PS2 services | [The service trace](ps2/service-stops.txt) records the stopped syscalls and descriptor words. The boot root at 0x1000d8 requests OSD at 0x131794 with a valid output address 0x1ffed10 and no configured OSD value. Of 41 SifGetReg stops, 40 read uninitialized register 0x80000000. Of 51 DMA stops, 49 include a final descriptor with flags 0x44 and two have zero count. | Capture the actual OSD and IOP command initialization in the emulator. Validate mailbox ownership, payload length, completion and interrupt order before accepting flagged transfers. Confirm that the ELF boot advances with the same inputs. Never treat a queued RPC as a completed raw copy. |
| Verification | Rebuilt all four graphs and ran the default and startup profiles, CPU comparisons, controller tests and 30 Rust console tests. | For each change rerun both cohorts, reject lost sites or old successes, and report new sites alongside recovered ones. Compare guest and C at the first divergent frame or service. Require complete boot, input-dependent motion, correct output and exit in generated C before claiming end-to-end parity. |

### Remaining entry outcomes

The [entry ledger](entries.csv) contains all 2,285 entries that previously did not return normally, including the 204 recovered entries. The last service seen can be earlier than the actual stop. The remaining 2,081 outcomes reconcile as follows.

| Code | Count | Follow-up |
|---|---:|---|
| 1 | 1,446 | Recover the caller, arguments, object lifetimes and mapped memory at the fault. Nintendo accounts for 1,235 of these. |
| 2 | 164 | Separate waits from compute loops with bounded budget sweeps and event traces. |
| 3 | 134 | Capture the incoming register or memory operand and resolve executable ownership. |
| 8 and 9 | 43 | Check 36 Xbox arithmetic stops and 7 EE trap paths against the actual input preconditions. |
| 10 | 214 | Address the 118 EE stops above and the 96 Xbox stops. The latter include 35 single-object waits and six thread creation requests. Trace scheduler and handle lifetimes before implementing them. |
| 15, 16 and 17 | 80 | Check one EE exit, one EE thread exit and 78 Xbox firmware handoffs against the expected lifecycle. They remain outside normal returns. |

## Integration

Upstream remained at [9b04013](https://github.com/sai2fast/zword/commit/9b04013f2ab58af864e59cea741462840e4b6b98). The refresh listed 48 open PRs. Changed-file checks on #114, #169, #202, #204, #205, #206, #212 and #217 found no direct console paths. [#169](https://github.com/sai2fast/zword/pull/169) and [#202](https://github.com/sai2fast/zword/pull/202) remain candidates for the general decompiler. The [prior isolated trials](../closure/integration.json) found 15 conflicts in a whole-branch merge. Keep the fork history and use a separate console-only integration branch for upstream review. No rebase or PR stacking was performed.

## Reproduce the checks

Use the pinned [fixtures and dependencies](../README.md) and the [earlier controller setup](../closure/README.md). Set `fixtures` to the absolute fixture root. Standalone scripts use the pinned guest files and an isolated build directory. The measured run reused object files only for byte-identical C inputs and replay headers. The commands below use a clean build.

```sh
set -eu
b="$PWD/benchmarks/console"
g="$b/gaps"
z="$PWD/target/debug/zword-console"
d=$(mktemp -d)
cargo build --locked --bin zword-console
cargo test --locked --bin zword-console
for test in binding_test module_test conformance closure/link_test; do
    python3 "$b/$test.py" "$z"
done
python3 "$g/ppc/verify.py" "$b/closure" "$fixtures" "$g/ppc"
python3 "$g/ps2/verify.py" "$b/closure" "$fixtures/ps2/source/demos/bin/dungeon_game.elf" "$d/ee"
cmp "$d/ee/sites.csv" "$g/ps2/sites.csv"
cmp "$d/ee/evidence.json" "$g/ps2/evidence.json"
python3 "$g/compare.py" merge "$d/combined"
python3 "$b/corpus.py" "$z" "$fixtures" "$d/build" -j 4 \
    --supplemental "$b/runtime/supplemental.json" --bindings "$d/combined" --trace-sites
python3 "$b/services.py" "$fixtures" "$d/build" "$d/replay" --budget 65536
Z_EE_REPORT=1 python3 "$b/services.py" "$fixtures" "$d/build" "$d/abi" --budget 65536 --startup 2>"$d/services.txt"
grep '^EE_STOP ' "$d/services.txt" | cmp - "$g/ps2/service-stops.txt"
python3 "$b/closure/late.py" "$z" "$fixtures" "$d/build" >"$d/late.json"
python3 "$g/compare.py" check "$fixtures" "$d/build" "$d/replay" "$d/abi" "$d/late.json" "$d/results"
python3 "$g/boot.py" "$z" "$fixtures" "$d/build" >"$d/boot.json"
for file in entries.csv sites.csv checks.json; do cmp "$d/results/$file" "$g/$file"; done
cmp "$d/boot.json" "$g/boot.json"
cmp "$d/late.json" "$g/late.json"
python3 "$b/power.py" --bin "$z" --cache "$fixtures/ppc" --linked
python3 "$b/ps2.py" "$z" "$fixtures/ps2" --linked
python3 "$b/xbox.py" "$z" "$fixtures/xbox" --linked
```

The optional `Z_EE_REPORT` diagnostics contain the guest root, stop PC, syscall selector, a0, a1 and any in-range DMA descriptor words in hexadecimal. Enabling diagnostics reproduced all service outputs byte for byte. For independent device and graphics checks see the [Duke tests](xid/DEVICE.md) and [live run](xid/README.md).
