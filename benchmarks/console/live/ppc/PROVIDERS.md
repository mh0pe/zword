# Application callback providers in Wiicross

This check narrows 31 previously conditional transfers across the two DOLs. It adds no in-image binding. Run from the repository root after obtaining the pinned fixtures.

```sh
for p in gamecube wii; do
    test -d "benchmarks/console/live/$p" || continue
    python3 benchmarks/console/live/ppc/providers.py "$fixtures/ppc" "$p" --check
done
python3 benchmarks/console/live/ppc/test_providers.py
```

**PNG, 22 sites.** Across the two builds, the verifier finds all 40 direct branches to 16 relevant PNG entry points. Each read and write wrapper has one direct application caller. Both error handlers are null. The wrappers clear both memory callbacks. The two constructors are the only direct callers of the handler setters. The check follows the argument registers, saved stack slots and setter stores. It accounts for all four allocator and eight deallocator inputs per build, including parent fields, preserved values and the default thunks.

For each build the verifier also scans the interval recorded in `providers.json` for overlapping non-stack D-form writes at the nine relevant offsets. Three offsets have no such writes. The others belong to the two setters, two cleanup paths that save and restore owner fields, or a numeric block. Four numerical stores share offsets with callbacks. Their signed guards exclude the entire DOL text range, which starts above 0x7fffffff. The verifier checks the operand registers, their preservation through the stores and the absence of intervening direct branch entries.

**Tables and audio, eight sites.** The only address constructions found in the specified immediate forms for the two listener tables per build feed indexed reads and a serial slot clear. Neither audio field has a directly overlapping D-form store anywhere in text. The only addi or ori with the audio displacement constructs an absolute GameCube data address.

**Wii polling, one site.** The only direct caller outside the polling routine supplies channel zero and a null callback. The three internal calls belong to the channel -1 path. The poll checks the original callback before invoking it.

**Scope.** These are checks on direct branches and linked code patterns, under ordinary ABI register preservation, independent owner and stack storage, and normal function entry. The entry audit rejects literal addresses anywhere in the original files and matching lis plus addi or ori pairs within 16 instructions. It cannot exclude all dynamically computed calls. The displacement scans cannot exclude shifted bases, indexed or bulk stores, external writers or aliasing. The independent path checks establish behavior on the exercised paths. No synthetic callback is installed.
