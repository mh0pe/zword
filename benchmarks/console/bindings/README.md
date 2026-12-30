# Cross-console callback coverage

The [site ledger](sites.csv) records 1,818 of 2,117 indirect instructions with at least one observed in-image target. The [299 open sites](remaining.csv) stay in the denominator. The new probes recovered 253 of the [previous 549](../next/README.md). Expanding the graph exposed 31 additional instructions, of which 28 now have targets. Of the original 758, 462 have targets and 296 remain open.

| Release | Recovered from 549 | Newly exposed with targets | Total with targets | Open | Pairs | Nodes |
|---|---:|---:|---:|---:|---:|---:|
| GameCube Wiicross | 9 / 40 | 0 / 0 | 195 / 226 | 31 | 455 | 117,843 |
| Wii Wiicross | 12 / 49 | 6 / 8 | 229 / 268 | 39 | 523 | 145,832 |
| PS2 Dungeon Game | 0 / 48 | 0 / 0 | 93 / 141 | 48 | 167 | 46,141 |
| Xbox Neverball | 232 / 412 | 22 / 23 | 1,301 / 1,482 | 181 | 2,789 | 408,524 |
| **Total** | **253 / 549** | **28 / 31** | **1,818 / 2,117** | **299** | **3,934** | **718,340** |

[Checks by platform](checks.json) show 401 new pairs, no withdrawn pairs and no lost sites. Each new pair requires an actual transfer under the stated conditions. A conditional replay may use a specific object, argument or branch. It does not establish that a player reached the path or that every possible destination is known.

## What remains

| Evidence for open instructions | GameCube | Wii | PS2 | Xbox |
|---|---:|---:|---:|---:|
| Kernel services, external loaders or physical boot transitions | 5 | 3 | 0 | 30 |
| Empty, disabled or bypassed in the tested state | 2 | 5 | 46 | 100 |
| Requires an input callback table | 0 | 0 | 2 | 0 |
| Still unverified | 24 | 31 | 0 | 51 |

A zero field or skipped branch can change under different inputs. The three newly exposed gaps are Wii 0x8001ce84 and 0x80023330 and Xbox 0x1837c7. The [boot receipts](boot.json) preserve physical addresses separately. The [Wii guard trials](wii_extra/wii-checks.json) reproduce four skips at three sites.

## Verification and limits

* **PowerPC.** The [checkpoint probes](nintendo/README.md) use original Wiicross images and read-only Dolphin state. The [serial interface](ppc_more/README.md) and [Wii shutdown and controller](wii_extra/README.md) probes run DOL code without checkpoints. The earlier 38-frame gameplay traces on each console remain the reference.
* **PS2.** The [Play! comparison](ps2/README.md) moves the texture decoder into generated C. All 47,523 transfers executed in C agreed with Play! by site, destination and count across two runs. All 208 player samples and eight images matched. The separate SDK path at 0x12abb4 had 12 fewer transfers during attack. None of the 48 outstanding callbacks fired.
* **Xbox.** The [register](registers/README.md), [memory](memory/README.md), [stream](streams/README.md), [optional device](optional/README.md) and [video](sdl/README.md) probes exercise guest tables, registration and dispatch. The [font](font/README.md), [variation](variation/README.md) and [SFNT](sfnt/README.md) probes use synthetic test fonts. Three methods missing from the original test font became callable with a format 14 map. The [software rendering comparison](render.json) with Unicorn matched all 246 stages, 15 pixel readbacks and 5,311 transfers. The [previous Cxbx display limitations](../next/render/README.md) still apply to the 3D scene.
* **Controller and simulation.** The [Xbox API replay](replay/README.md) matched all 93 DMA reports and 93 physics samples with compiled Cxbx USB delivery. Selective compilation reduced median API time for the three runs from 3.122 s to 1.434 s. The test starts with cached level geometry and a pre-enumerated controller.
* **Kernel calls.** The [resolver](../../../src/console/resolve.rs) follows a bounded set of control-flow predecessors and checks explicit and implicit register writes. A named service runs only when the live target and verified slot agree. The [import tests](imports/README.md) validated 30 calls to 13 exports, 90 alternate dispatches and 120 rejection cases. The harness supplies mock service bodies. These 30 PCs remain outside the in-image numerator.
* **Startup.** Both 65,536-step profiles reproduced the archived logs except for Xbox root 0xd7d40. The second RtlInitAnsiString call at 0xd7d77 now completes. The minimal host stops at IoCreateSymbolicLink at 0xd7d7b. [The comparison](profiles.py) requires that precise event sequence and reconstructs the archived digest for each full log. All 4,295 previous normal returns across 6,376 entries were retained.
* **Translation.** The [23 source-known routines](source-checks.json) passed 326,328 cases. The merged graph built without instruction gaps. Generated C and independent CPU execution were compared on all 3,934 recorded pairs and all 2,117 control cases. The [late-binding run](late.json) had zero failures. Synthetic control addresses never enter the evidence manifests. No original games, snapshots, media or generated game sources are included.

## Reproduction

Use the [pinned inputs](../README.md) and dependencies in each probe guide. Supply absolute paths in fixtures and scratch. The incremental build reused object files only when the C source and replay header were identical. The following clean build starts at the Zword root. The first three tests use only committed evidence and Python.

```sh
set -eu
b="$PWD/benchmarks/console"
n="$b/next"
d="$b/bindings"
python3 "$d/verify_results.py"
python3 "$d/ps2/test_ps2.py"
python3 "$n/verify_results.py"
z="$PWD/target/debug/zword-console"
cargo build --locked --bin zword-console
cargo test --locked --bin zword-console
for t in binding_test module_test conformance closure/link_test; do
    python3 "$b/$t.py" "$z"
done
python3 "$d/integrate.py" merge "$scratch/combined"
python3 "$b/corpus.py" "$z" "$fixtures" "$scratch/build" -j 4 \
    --supplemental "$scratch/combined/supplemental.json" --bindings "$scratch/combined" --trace-sites
python3 "$b/services.py" "$fixtures" "$scratch/build" "$scratch/control" --budget 65536
python3 "$b/services.py" "$fixtures" "$scratch/build" "$scratch/startup" --budget 65536 --startup
python3 "$b/closure/late.py" "$z" "$fixtures" "$scratch/build" >"$scratch/late.json"
python3 "$b/gaps/boot.py" "$z" "$fixtures" "$scratch/build" >"$scratch/boot.json"
python3 "$d/integrate.py" check "$fixtures" "$scratch/build" "$scratch/control" \
    "$scratch/startup" "$scratch/late.json" "$scratch/report"
cmp "$d/sites.csv" "$scratch/report/sites.csv"
cmp "$d/checks.json" "$scratch/report/checks.json"
python3 "$d/remaining.py" | cmp - "$d/remaining.csv"
xbe="$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe"
python3 "$n/xbox/check_slices.py" "$xbe" "$scratch/build" --expanded
python3 "$d/imports/check.py" "$xbe" "$scratch/build/xbox.graph" "$scratch/build/xbox.mod" | cmp - "$d/imports/receipt.json"
python3 "$n/xbox/render_probe.py" "$xbe" "$scratch/build/xbox.mod" "$scratch/render.json"
cmp "$d/render.json" "$scratch/render.json"
python3 "$b/power.py" --bin "$z" --cache "$fixtures/ppc" --linked >"$scratch/power.log"
python3 "$b/ps2.py" "$z" "$fixtures/ps2" --linked >"$scratch/ps2.log"
python3 "$b/xbox.py" "$z" "$fixtures/xbox" --linked >"$scratch/xbox.log"
python3 "$n/source_checks.py" "$scratch/power.log" "$scratch/ps2.log" "$scratch/xbox.log" | cmp - "$d/source-checks.json"
```

