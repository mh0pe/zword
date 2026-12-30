# Callback reachability for the 177 follow-up sites

The [per-site ledger](exclusions.csv) classifies the 177 conditional rows of the [previous assessment](resolution.csv). Every row now has an exclusion under the execution and registration assumptions in its platform report. No new in-image destination was observed for these sites. Keep the guarded dispatch paths in the translator.

| Release | No synchronous path | Verified registration and guard | State invariant | Fatal error and guard | Total |
|---|---:|---:|---:|---:|---:|
| [GameCube](https://github.com/mh0pe/zword/tree/338aca06a07daf0a86b3973bd6f5fcf8b17c7e3c/benchmarks/console/live/gamecube) | 4 | 20 | 0 | 0 | 24 |
| [Wii](https://github.com/mh0pe/zword/tree/2dba2fb38173c7f18743b1e0e3162588b0ffb425/benchmarks/console/live/wii) | 16 | 18 | 0 | 0 | 34 |
| [Xbox](https://github.com/mh0pe/zword/tree/3c565b1c5c3b16254bd7c741d4933fe43b7e716d/benchmarks/console/live/xbox) | 0 | 112 | 3 | 4 | 119 |
| Total | 20 | 150 | 3 | 4 | 177 |

## Limits of the claim

- [Nintendo evidence](https://github.com/mh0pe/zword/blob/2dba2fb38173c7f18743b1e0e3162588b0ffb425/benchmarks/console/live/ppc/EXTENDED.md) comes from the original DOLs, the synchronous cold hosts, the registered destinations and the specified field owners. Adding literal and trace roots makes 15 of 20 sites reachable in the wider control-flow graph. Five Wii sites still have no path. At Wii 0x80027cf8 an alternate entry at 0x80028160 can bypass the original guard in the wider graph.
- [Xbox driver evidence](https://github.com/mh0pe/zword/blob/3c565b1c5c3b16254bd7c741d4933fe43b7e716d/benchmarks/console/live/xbox/RELEASE_SDL.md) covers 79 zero-slot checks plus the GL window, mouse-mode and timer-list invariants. It assumes linked providers, serialized API work, conventional entry and valid objects.
- [Xbox codec evidence](https://github.com/mh0pe/zword/blob/3c565b1c5c3b16254bd7c741d4933fe43b7e716d/benchmarks/console/live/xbox/CODEC_PROOF.md) covers 33 optional callback guards and four JPEG backing-store methods. Two of the JPEG exclusions depend on recognizing a five-byte relative jump whose first four bytes would otherwise look like a pointer. The checker verifies the instruction and retains independent references.

New handlers, devices, aliases, indirect destinations, or inputs that contradict an invariant require a new review. The ledger distinguishes these scoped conclusions from the historical count of 1,868 of 2,145 sites with at least one verified in-image destination. The historical graph also contains 38 external sites, four empty lists and 235 scoped exclusions including the 58 assessed previously.

## Trace comparison

Both Nintendo runs covered 796 gameplay frames, 170 cursor positions and 79 board changes. The cell histories matched across platforms. Unicorn independently replayed 57,519 GameCube and 57,564 Wii indirect instructions using the original text and recorded branch registers. The cross-check covers individual branch instructions. The original full-system comparison covers the shorter prefix. The supplemental Xbox image and font matrix exercised 3,269 guard visits across 20 branches, including 70 PNG combinations and ten JPEG decodes. No absence of a callback in a trace is used alone to prove an exclusion.

## Reproduction

Combine the common files with the three platform commits linked above. Keep the [PS2 evidence](https://github.com/mh0pe/zword/tree/e94203ab911d40db8f46b4cd84c369d04795393d/benchmarks/console/live/ps2) for the earlier full-corpus audit. Overlay the platform-specific directories and the matching ppc directory. Retain the latest common files on this branch. Then run these checks from benchmarks/console/live.

~~~sh
set -e
python3 -B resolve_sites.py all --check
python3 -B check_cohort.py
python3 -B close_cohort.py --check
for t in test_cohort.py test_close_cohort.py ppc/test_extended.py xbox/test_release_sdl.py xbox/test_sdl_paths.py xbox/test_codec_proof.py
do
    python3 -B "$t"
done
~~~

The offline checks reject missing or duplicate addresses, changed site membership, altered witnesses and stale ledger rows. Reproducing the underlying proofs requires the original releases and the module builds described in the platform reports.
