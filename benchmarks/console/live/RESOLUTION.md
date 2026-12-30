# Console transfer review

The [site ledger](resolution.csv) tracks the 278 PCs still missing a game destination at the start of this pass. **One PC gained three verified targets.** Across the entire corpus, 1,868 of 2,145 sites have an observed in-image destination. Another 38 have external destinations. There are 4,015 recorded in-image pairs.

| Release | Starting PCs | Newly bound | External | Empty linker lists | Excluded in model | Conditional |
|---|---:|---:|---:|---:|---:|---:|
| [GameCube](https://github.com/mh0pe/zword/tree/544cb2b61fa23b89dea786e96d9ac30604a4d884/benchmarks/console/live/gamecube) | 31 | 0 | 5 | 2 | 0 | 24 |
| [Wii](https://github.com/mh0pe/zword/tree/2aaf06d7905de420afb78ad63d22a1ab98e75701/benchmarks/console/live/wii) | 39 | 0 | 3 | 2 | 0 | 34 |
| [PS2](https://github.com/mh0pe/zword/tree/e94203ab911d40db8f46b4cd84c369d04795393d/benchmarks/console/live/ps2) | 48 | 0 | 0 | 0 | 48 | 0 |
| [Xbox](https://github.com/mh0pe/zword/tree/d78f50ed004be6dd5a2356eb5676597528127ef2/benchmarks/console/live/xbox) | 160 | 1 | 30 | 0 | 10 | 119 |
| Total | 278 | 1 | 38 | 4 | 58 | 177 |

## What changed

The Xbox PNG reader has no flush handler. The writer installs three different handlers over the tested lifetimes. Each of the following destinations comes from the pinned executable. The test enters the lookup on a guest-created writer after the indicated setup. It checks each intermediate instruction, integer register and the unchanged stack pointer through the jump. These are library dispatch tests. They do not establish a gameplay occurrence.

| Site | Target | Registration |
|---|---|---|
| 0xeb88e | 0xeb8a0 | Writer constructor |
| 0xeb88e | 0x399d0 | Application file output |
| 0xeb88e | 0xe23e0 | Library memory output |

The rebuilt Xbox module contains 410,151 nodes, an increase of 20, with no additional indirect sites. Its differential check covers 1,510 controlled sites and 2,850 recorded pairs. The 52 extra pairs seen in earlier startup and switch tests remain separate from the binding count.

## Reading the evidence

- The 38 external transfers comprise 30 kernel imports, six loader branches and two physical-mode returns. The four empty linker lists have no application entry to invoke in the pinned DOLs.
- The PS2 model excludes two unused reader APIs, 43 in-memory decoder callbacks and three SDK slots. Its source, graph, entry-point and aliasing assumptions are in [the certificate](https://github.com/mh0pe/zword/tree/e94203ab911d40db8f46b4cd84c369d04795393d/benchmarks/console/live/ps2/CERTIFY.md).
- The Xbox model excludes ten sites after including the supplemental startup module, all observed startup PCs, existing transfer destinations, and all literal addresses in the image that resolve to represented PCs. New computed destinations could invalidate those exclusions. The narrower entry-only result is diagnostic.
- The 177 conditional sites include 58 on the Nintendo builds and 119 on Xbox. The Nintendo checks include 22 PNG sites at which the application supplies null callbacks. On Xbox, 64 of the 119 are SDL video or mouse operations. A null registration during a test does not establish what every caller or device can do.
- The test classification never licenses a translator to delete a branch. Adding a new binding requires an actual destination from the release, verification of the transfer and a rebuilt differential. The generated Xbox startup trace ends at a video interrupt. It does not demonstrate gameplay.

## Reproduce

Use a combined checkout of this common branch and the four commits linked above. Paths in the ledger are relative to this directory after combining the branches. These offline checks read the frozen inputs and platform evidence. Platform-specific documentation explains how to regenerate the receipts with the original binaries.

~~~sh
cd benchmarks/console/live
python3 -B resolve_sites.py all --check
python3 -B audit_sites.py all
for f in test_join.py test_audit_sites.py test_resolution.py ppc/test_providers.py \
         ppc/test_registrations.py ps2/test_certify.py xbox/test_xbox.py xbox/test_vacant.py
do
    python3 -B "$f" || exit 1
done
~~~

The strict graph count of 277 PCs without in-image targets after this pass includes all external transfers, the empty lists and the model exclusions. It does not measure the same thing as the 177 uncertain cases in the follow-up ledger.
