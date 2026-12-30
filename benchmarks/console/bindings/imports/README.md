# Xbox kernel call verification

[The verifier](check.py) compares each guarded register call with the original Neverball XBE and the calling conventions in the pinned [nxdk export list](https://github.com/XboxDev/nxdk/blob/fafbe41b48fa00a31b79dd49ad1f86a30adcdd9e/lib/xboxkrnl/xboxkrnl.exe.def). [The subset of export metadata](exports.py) contains names and argument sizes only.

[The receipt](receipt.json) covers all 30 guarded call instructions in this build and 13 distinct kernel exports. It preserves all [13 earlier records](../../next/xbox/tables/imports.json). Of the 17 additions, nine cross alignment padding. The shortest verified paths for nine sites include a preceding call that must preserve the target register. These sets overlap. All 30 generated service entries, 90 alternate dispatch tests and 120 rejection tests passed.

The release has 89 entries in the kernel thunk list. The verifier checks the XBE digest and the full list bounds, validates the register and slot in each decoded load, and checks the intervening instructions for overwrites of that register or its aliases. Across an intervening call it requires a callee-saved register. The test executes the load and the indirect CALL separately with Unicorn. They share register state.

The verifier also checks for a path between the load and CALL through compiled guest instructions. Direct jumps follow their target, conditional branches allow either successor, and called routines can return. Every uncompiled instruction in the decoded interval must be a NOP. The receipt lists the shortest path's non-sequential branches and instruction and call counts, alongside the skipped linear interval. These paths are control-flow checks. Only the endpoint instructions execute. A passing result establishes the external destination under those conditions. It cannot establish how often that path runs in gameplay.

[The C harness](check.c) steps the same two instructions in the linked Zword module. It records the actual slot read, checks the return address and argument cleanup, and uses a mock service for the ABI boundary. It never runs a kernel implementation. For each site it checks eight cases.

| Inputs | Required result |
|---|---|
| The register and slot match the expected ordinal | Invoke the named service once and resume at the guest instruction after the CALL. |
| The register changes, the slot changes, or both change to the same different value | All three variants must retain dynamic dispatch to the live register and push the guest return address. |
| Incorrect return address, incorrect stack cleanup, rejected service, or absent service | All four variants must report service fault 10. |

The controls change only private register or memory copies. The verifier rechecks all mapped sections and the on-disk XBE digest after the run. These results remain separate from in-image destinations.

## Reproduction

Run from the repository root on Linux with a C compiler, Capstone and Unicorn. Use the [generated modules](../README.md) built with site tracing. Set `fixtures` and `build` to the release and build directories.

```sh
set -eu
d=benchmarks/console/bindings/imports
python3 "$d/check.py" "$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe" \
    "$build/xbox.graph" "$build/xbox.mod" >"$build/import-check.json"
cmp "$d/receipt.json" "$build/import-check.json"
```
